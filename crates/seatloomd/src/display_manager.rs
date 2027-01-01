//! Built-in display-manager coordinator.
//!
//! One Greeter service per machine, one view per Seat. The coordinator owns the
//! transient form, the start hand-off and the session process; the Seat
//! lifecycle, trusted coverage, challenge and producer authorization stay in
//! the control-plane engine. Every effect is committed by
//! [`SeatEffectCommitter`] under one Engine lock; real external starts run on
//! the managed starter and never hold that lock.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::mpsc::TryRecvError;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use seatloom_core::{
    AccountCandidate, Authenticator, AuthorityBinding, DeviceResumeProof, Engine, GreeterAction,
    GreeterChallenge, GreeterPhase, GreeterPurpose, ProcessSessionLauncher, SeatState,
    SessionLaunch, SessionLauncher, TrustedLayerKind,
};

use crate::account_history::{AccountHistoryRuntime, LoginAccountFact, ProjectionSnapshot};
use crate::cleanup::{AuthResultOutcome, CleanupExecutor, SessionLease};
use crate::control::TrustedInputEvent;
use crate::effect::{
    ActiveKind, AuthOutcome, AuthResultBinding, AuthorityKind, CommitOutcome, JobRegistry,
    PauseReport, Presented, PublicationGate, Retired, SeatBinding, SeatEffectCommitter,
    SessionReadyOutcome, SubmitAuthBinding,
};
use crate::revocation::{
    AttemptHandle, AttemptSnapshot, AttemptSpec, Disposition, FormView, PendingRecoveryKind,
    RevocationAuthority,
};
use crate::server::TrustedInputQueue;
use crate::starter::{
    spawn as spawn_starter, StartEvent, StartGate, StartRequest, Starter, StarterDeps, StarterHooks,
};

#[derive(Debug)]
pub enum DisplayCommand {
    Lock,
    Logout,
    Resume {
        device_reprobed: bool,
        new_device_generation: u32,
    },
    /// Cooperative platform pause: seal every effect, stop scanout and
    /// disable the session inside the signal's single deadline, then report
    /// whether the terminal conclusion was proven before it.
    PlatformPause {
        device_generation: u64,
        deadline: Instant,
        ack: std::sync::mpsc::Sender<PauseReport>,
    },
    Authority(AuthorityKind),
    /// Managed platform VT entry; commits through the Seat's live barrier,
    /// not the low-level control plane.
    VtYield {
        trusted_coverage_proven: bool,
        stop_scan_proven: bool,
    },
    Hotplug {
        layout_generation: u32,
    },
}

/// Queue of privileged display-manager commands with one live consumer.
/// The consumer token is granted by `DisplayManager::start` and revoked when
/// the manager drops, so an exited manager's unconsumed actions can never be
/// claimed by a later instance.
#[derive(Clone, Default)]
pub struct DisplayCommandQueue {
    state: Arc<Mutex<DisplayCommandQueueState>>,
}

#[derive(Default)]
struct DisplayCommandQueueState {
    commands: VecDeque<(u64, DisplayCommand)>,
    consumer: Option<u64>,
    next_consumer: u64,
}

impl DisplayCommandQueue {
    pub fn new() -> Self {
        Self::default()
    }

    /// Grant sole consumer ownership to a newly started display manager.
    pub fn register_consumer(&self) -> u64 {
        let mut state = self.state.lock().expect("display command queue");
        state.next_consumer += 1;
        let token = state.next_consumer;
        state.consumer = Some(token);
        state.commands.clear();
        token
    }

    /// Withdraw consumer ownership and invalidate every unconsumed action it
    /// accepted.
    pub fn revoke_consumer(&self, token: u64) {
        let mut state = self.state.lock().expect("display command queue");
        if state.consumer == Some(token) {
            state.consumer = None;
        }
        state.commands.retain(|(owner, _)| *owner != token);
    }

    pub fn has_live_consumer(&self) -> bool {
        self.state
            .lock()
            .expect("display command queue")
            .consumer
            .is_some()
    }

    /// Enqueue an action only while a consumer is live. The liveness check and
    /// the enqueue happen under the same lock as a revoke, so `true` means the
    /// live consumer owns the command and `false` means nobody would.
    pub fn enqueue(&self, command: DisplayCommand) -> bool {
        let mut state = self.state.lock().expect("display command queue");
        let Some(consumer) = state.consumer else {
            return false;
        };
        state.commands.push_back((consumer, command));
        true
    }

    /// Take the commands addressed to this consumer. Actions accepted by an
    /// older consumer are discarded rather than handed to a replacement.
    pub fn drain(&self, token: u64) -> Vec<DisplayCommand> {
        let mut state = self.state.lock().expect("display command queue");
        let live = state.consumer == Some(token);
        let mut taken = Vec::new();
        let mut remaining = VecDeque::with_capacity(state.commands.len());
        while let Some((owner, command)) = state.commands.pop_front() {
            if owner == token {
                if live {
                    taken.push(command);
                }
            } else {
                remaining.push_back((owner, command));
            }
        }
        state.commands = remaining;
        taken
    }

    pub fn len(&self) -> usize {
        self.state
            .lock()
            .expect("display command queue")
            .commands
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplayOutput {
    pub output_id: u64,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone)]
pub struct DisplayManagerConfig {
    pub host_label: String,
    pub seat_name: String,
    pub pam_service: String,
    pub session_command: Option<PathBuf>,
    pub session_args: Vec<String>,
    pub input_available: bool,
    pub rescue_available: bool,
    pub osk_available: bool,
    pub preparation_timeout: Duration,
    pub auth_timeout: Duration,
    /// Deadline within which a form submission is accepted before the
    /// challenge is withdrawn without delivering the secret.
    pub login_accept_timeout: Duration,
    /// Deployment config generation the Greeter was started with; a
    /// submission bound to another generation is refused.
    pub config_generation: String,
}

impl Default for DisplayManagerConfig {
    fn default() -> Self {
        DisplayManagerConfig {
            host_label: "local".to_string(),
            seat_name: "seat0".to_string(),
            pam_service: "seatloom".to_string(),
            session_command: None,
            session_args: Vec::new(),
            input_available: true,
            rescue_available: false,
            osk_available: false,
            preparation_timeout: Duration::from_secs(15),
            auth_timeout: Duration::from_secs(30),
            login_accept_timeout: Duration::from_secs(30),
            config_generation: "deployment".to_string(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum DisplayError {
    #[error("no trusted surface could be presented: {0}")]
    Present(String),
    #[error("trusted surface was rejected: {0}")]
    Rejected(String),
    #[error("trusted surface commit is uncertain: {0}")]
    Uncertain(String),
}

struct PendingSession {
    job_id: u64,
    cleanup: Option<SessionLease>,
    deadline: Instant,
    ready: Option<Box<dyn seatloom_core::LoginSession>>,
}

struct DisplayManagerDeps {
    auth: Option<Arc<dyn Authenticator>>,
    launcher: Option<Arc<dyn SessionLauncher>>,
    trusted: TrustedInputQueue,
    commands: Option<DisplayCommandQueue>,
    cleanup: Arc<dyn CleanupExecutor>,
    authority: Arc<RevocationAuthority>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AttemptPhase {
    Verifying,
    Running,
    Invalidated,
    Settling,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AttemptView {
    Expire,
    Cancel,
    Suppress,
    Reject,
    Stale,
}

/// The sole owner of one manual submission: fixed identity, the challenge and
/// job this attempt actually obtained, its deferred result and every cleanup
/// obligation. It stays alive until the worker finished, the original job was
/// withdrawn, its exact challenge was disposed of and every resource close was
/// confirmed by the executor.
struct AttemptOwner {
    handle: AttemptHandle,
    view_generation: u64,
    config: SubmissionConfig,
    deadline: Instant,
    purpose: GreeterPurpose,
    form_challenge: GreeterChallenge,
    form_attempt_id: u64,
    seat: Option<SeatBinding>,
    authority_binding: Option<AuthorityBinding>,
    phase: AttemptPhase,
    binding: Option<AuthResultBinding>,
    worker_pending: bool,
    job_verified: bool,
    deferred_result: Option<AuthResultOutcome>,
    cleanup: Vec<SessionLease>,
    withdraw_job: Option<u64>,
    revoke: Option<AuthResultBinding>,
    view_action: AttemptView,
    /// `Some(unavailable)` while a complete negative result is waiting for
    /// the Engine/job locks to withdraw its challenge and publish the form.
    negative: Option<bool>,
    success_seq: Option<u64>,
    login_fact: Option<LoginAccountFact>,
}

#[derive(Clone, Debug)]
struct PendingLoginFact {
    seq: u64,
    fact: LoginAccountFact,
}

impl AttemptOwner {
    fn job_id(&self) -> Option<u64> {
        self.binding.map(|binding| binding.job_id)
    }

    fn add_cleanup(&mut self, lease: Option<SessionLease>) {
        if let Some(lease) = lease {
            self.cleanup.push(lease);
        }
    }

    fn add_resources(&mut self, leases: Vec<SessionLease>) {
        for lease in leases {
            self.cleanup.push(lease);
        }
    }

    fn has_inflight_cleanup(&self) -> bool {
        self.cleanup.iter().any(|lease| !lease.is_closed())
    }
}

/// Outcome of reading the current trusted submission configuration, the
/// login authority and the configured fixed entry. Only `Accepted` permits a
/// challenge to be issued and a secret to be delivered; `Pending` keeps the
/// same deadline running without resetting it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptanceProbeResult {
    Accepted,
    Pending,
    Rejected(&'static str),
}

/// One protected deployment configuration snapshot read at submission. The
/// acceptance window, login authority service and fixed entry are bound to
/// this exact snapshot; a later read that differs invalidates the attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionConfig {
    pub generation: String,
    pub login_accept_timeout: Duration,
    pub pam_service: String,
    pub fixed_entry: String,
    pub user_session_entry: String,
}

fn validate_submission_config(config: &SubmissionConfig) -> Result<(), &'static str> {
    if config.generation.trim().is_empty()
        || config.login_accept_timeout.is_zero()
        || config.pam_service.trim().is_empty()
        || config.pam_service.contains('/')
        || config.pam_service.contains(char::is_whitespace)
        || config.user_session_entry.trim().is_empty()
        || !config.user_session_entry.starts_with('/')
        || config.user_session_entry.contains(char::is_whitespace)
        || config.fixed_entry.trim().is_empty()
        || !config.fixed_entry.starts_with('/')
        || config.fixed_entry.contains(char::is_whitespace)
    {
        return Err("trusted submission configuration is incomplete");
    }
    if config.fixed_entry != config.user_session_entry {
        return Err("fixed entry does not match the protected session entry");
    }
    Ok(())
}

type VtCommit = dyn Fn(bool, bool) -> Result<(), &'static str> + Send + Sync;
pub type SubmissionConfigSource = Arc<dyn Fn() -> Option<SubmissionConfig> + Send + Sync>;
pub type AuthorityProof = Arc<dyn Fn(&AuthorityBinding) -> AcceptanceProbeResult + Send + Sync>;
pub type AttemptAcceptanceProbe = Arc<dyn Fn(u64) -> AcceptanceProbeResult + Send + Sync>;

pub struct DisplayManager {
    committer: SeatEffectCommitter,
    authority: Arc<RevocationAuthority>,
    owner_token: u64,
    config: DisplayManagerConfig,
    cleanup: Arc<dyn CleanupExecutor>,
    trusted: TrustedInputQueue,
    commands: DisplayCommandQueue,
    view: FormView,
    starter: Option<Starter>,
    gate: Arc<StartGate>,
    #[allow(dead_code)]
    hooks: Arc<StarterHooks>,
    dirty: bool,
    retire_pending: bool,
    last_state: Option<SeatState>,
    shift: bool,
    attempt: Option<AttemptOwner>,
    deferred_cleanup: Vec<SessionLease>,
    pending_session: Option<PendingSession>,
    pending_commands: VecDeque<DisplayCommand>,
    form_pending: Option<SeatState>,
    consumer_token: Option<u64>,
    buffered_events: VecDeque<StartEvent>,
    acceptance_probe: Option<Arc<dyn Fn() -> AcceptanceProbeResult + Send + Sync>>,
    attempt_acceptance_probe: Option<AttemptAcceptanceProbe>,
    authority_proof: Option<AuthorityProof>,
    auth: Option<Arc<dyn Authenticator>>,
    config_source: Option<SubmissionConfigSource>,
    starter_config: Arc<Mutex<Option<SubmissionConfigSource>>>,
    orphans: Vec<AttemptSnapshot>,
    input_probe: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    input_available_now: bool,
    has_authenticator: bool,
    vt_commit: Option<Arc<VtCommit>>,
    session_control_path: Option<PathBuf>,
    account_history: Option<Arc<AccountHistoryRuntime>>,
    pending_login_fact: Option<PendingLoginFact>,
    pending_projection: Option<(ProjectionSnapshot, bool)>,
    #[cfg(test)]
    on_acceptance_revoked: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl DisplayManager {
    pub fn set_render_plane(&mut self, render_plane: Arc<Mutex<crate::render_plane::RenderPlane>>) {
        self.committer.set_render_plane(render_plane);
    }

    pub fn new(
        engine: Arc<Mutex<Engine>>,
        outputs: Vec<DisplayOutput>,
        config: DisplayManagerConfig,
        auth: Option<Arc<dyn Authenticator>>,
        launcher: Option<Arc<dyn SessionLauncher>>,
        trusted: TrustedInputQueue,
        commands: Option<DisplayCommandQueue>,
    ) -> Self {
        let seat_id = engine.lock().expect("engine lock").seat_id();
        Self::with_cleanup(
            engine,
            outputs,
            config,
            DisplayManagerDeps {
                auth,
                launcher,
                trusted,
                commands,
                cleanup: crate::cleanup::default_cleanup_executor(),
                authority: RevocationAuthority::for_seat(seat_id),
            },
        )
    }

    /// Construct a display manager bound to a Seat-level authority owned by
    /// the composition root. An in-process replacement for the same Seat must
    /// pass the same authority so pending attempts and worker close
    /// completions carry across generations.
    #[allow(clippy::too_many_arguments)]
    pub fn with_authority(
        engine: Arc<Mutex<Engine>>,
        outputs: Vec<DisplayOutput>,
        config: DisplayManagerConfig,
        auth: Option<Arc<dyn Authenticator>>,
        launcher: Option<Arc<dyn SessionLauncher>>,
        trusted: TrustedInputQueue,
        commands: Option<DisplayCommandQueue>,
        authority: Arc<RevocationAuthority>,
    ) -> Self {
        Self::with_cleanup(
            engine,
            outputs,
            config,
            DisplayManagerDeps {
                auth,
                launcher,
                trusted,
                commands,
                cleanup: crate::cleanup::default_cleanup_executor(),
                authority,
            },
        )
    }

    fn with_cleanup(
        engine: Arc<Mutex<Engine>>,
        outputs: Vec<DisplayOutput>,
        config: DisplayManagerConfig,
        deps: DisplayManagerDeps,
    ) -> Self {
        let DisplayManagerDeps {
            auth,
            launcher,
            trusted,
            commands,
            cleanup,
            authority,
        } = deps;
        let launcher = launcher.or_else(|| {
            config
                .session_command
                .as_ref()
                .filter(|command| !command.as_os_str().is_empty())
                .map(|command| {
                    Arc::new(ProcessSessionLauncher::new(
                        command.clone(),
                        config.session_args.clone(),
                    )) as Arc<dyn SessionLauncher>
                })
        });
        let has_authenticator = auth.is_some();
        let input_available_now = config.input_available;
        let (owner_token, form, orphans) =
            authority.claim_owner(config.rescue_available, config.osk_available);
        let view = FormView::new(authority.clone(), form);
        let jobs = Arc::new(Mutex::new(JobRegistry::default()));
        let gate = Arc::new(StartGate::new());
        let segments = Arc::new(Mutex::new(()));
        let hooks = Arc::new(StarterHooks::new());
        let starter_config: Arc<Mutex<Option<SubmissionConfigSource>>> = Arc::new(Mutex::new(None));
        let starter = if auth.is_some() || launcher.is_some() {
            Some(spawn_starter(StarterDeps {
                gate: gate.clone(),
                engine: engine.clone(),
                jobs: jobs.clone(),
                authority: authority.clone(),
                auth: auth.clone(),
                launcher: launcher.clone(),
                hooks: hooks.clone(),
                segments: segments.clone(),
                config_source: starter_config.clone(),
                cleanup: cleanup.clone(),
            }))
        } else {
            None
        };
        let mut committer = SeatEffectCommitter::new(
            engine,
            outputs,
            jobs,
            gate.clone(),
            segments,
            authority.clone(),
        );
        committer.set_timeouts(config.auth_timeout, config.preparation_timeout);
        committer.set_owner_token(owner_token);
        DisplayManager {
            committer,
            authority,
            owner_token,
            config,
            cleanup,
            trusted,
            commands: commands.unwrap_or_default(),
            view,
            starter,
            gate,
            hooks,
            dirty: false,
            retire_pending: false,
            last_state: None,
            shift: false,
            attempt: None,
            deferred_cleanup: Vec::new(),
            pending_session: None,
            pending_commands: VecDeque::new(),
            form_pending: None,
            consumer_token: None,
            buffered_events: VecDeque::new(),
            acceptance_probe: None,
            attempt_acceptance_probe: None,
            authority_proof: None,
            auth: auth.clone(),
            config_source: None,
            starter_config,
            orphans,
            input_probe: None,
            input_available_now,
            has_authenticator,
            vt_commit: None,
            session_control_path: None,
            account_history: None,
            pending_login_fact: None,
            pending_projection: None,
            #[cfg(test)]
            on_acceptance_revoked: None,
        }
    }

    pub(crate) fn set_account_history(&mut self, history: Arc<AccountHistoryRuntime>) {
        self.account_history = Some(history);
    }

    pub fn set_vt_commit(&mut self, commit: Arc<VtCommit>) {
        self.vt_commit = Some(commit);
    }

    /// Attach the managed domain-host ledger so accepted logins register their
    /// Host scope and logout retires it.
    pub fn set_domain_hosts(&mut self, hosts: crate::domain::SharedDomainHosts) {
        self.committer.set_domain_hosts(hosts);
    }

    /// Expose the session control socket to the session agent that the
    /// launcher starts for this login.
    pub fn set_session_control_path(&mut self, path: PathBuf) {
        self.session_control_path = Some(path);
    }

    #[cfg(test)]
    pub(crate) fn set_on_acceptance_revoked(&mut self, hook: impl Fn() + Send + Sync + 'static) {
        self.on_acceptance_revoked = Some(Arc::new(hook));
    }

    pub fn set_acceptance_probe(
        &mut self,
        probe: Arc<dyn Fn() -> AcceptanceProbeResult + Send + Sync>,
    ) {
        self.acceptance_probe = Some(probe);
    }

    pub fn set_attempt_acceptance_probe(&mut self, probe: AttemptAcceptanceProbe) {
        self.attempt_acceptance_probe = Some(probe);
    }

    /// Install the C-71-B1 proof closure evaluated at submission for the
    /// attempt's Seat/View/attempt/config/deadline binding.
    pub fn set_authority_proof(&mut self, proof: AuthorityProof) {
        self.authority_proof = Some(proof);
    }

    pub fn set_submission_config_source(&mut self, source: SubmissionConfigSource) {
        *self.starter_config.lock().expect("starter config source") = Some(source.clone());
        self.config_source = Some(source);
    }

    /// Live trusted-input availability for this Seat. When it turns false the
    /// form, challenge and any in-flight attempt are withdrawn immediately;
    /// readiness is never published from a stale input count.
    pub fn set_input_probe(&mut self, probe: Arc<dyn Fn() -> bool + Send + Sync>) {
        self.input_probe = Some(probe);
    }

    pub fn view(&self) -> FormView {
        self.view.clone()
    }

    #[cfg(test)]
    pub(crate) fn form_handle(&self) -> crate::revocation::FormHandle {
        self.view.handle()
    }

    pub fn active_session(&self) -> Option<u32> {
        self.committer.active_session()
    }

    pub fn greeter_phase(&self) -> GreeterPhase {
        self.view.phase()
    }

    /// Shared start gate for authority-loss sealing and resume reopening.
    pub fn gate(&self) -> Arc<StartGate> {
        self.gate.clone()
    }

    #[cfg(test)]
    pub fn committer(&mut self) -> &mut SeatEffectCommitter {
        &mut self.committer
    }

    #[cfg(test)]
    pub(crate) fn authority(&self) -> Arc<RevocationAuthority> {
        self.authority.clone()
    }

    fn bump_view_generation(&self) -> u64 {
        self.authority.next_view_generation()
    }

    #[cfg(test)]
    pub fn set_before_start(&mut self, hook: impl Fn() + Send + Sync + 'static) {
        *self.hooks.before_start.lock().expect("before_start hook") = Some(Arc::new(hook));
    }

    #[cfg(test)]
    pub fn set_after_start(&mut self, hook: impl Fn() + Send + Sync + 'static) {
        *self.hooks.after_start.lock().expect("after_start hook") = Some(Arc::new(hook));
    }

    #[cfg(test)]
    pub fn set_before_pam_entry(&mut self, hook: impl Fn() + Send + Sync + 'static) {
        #[cfg(test)]
        {
            *self
                .hooks
                .before_pam_entry
                .lock()
                .expect("before_pam_entry hook") = Some(Arc::new(hook));
        }
    }

    /// Inputs for the single form-publication gate. `require_idle` adds the
    /// owner obligation: no live attempt, pending session or outstanding
    /// cleanup may still own a challenge or PAM resource.
    fn form_gate(&self, require_idle: bool) -> PublicationGate {
        self.form_gate_except(None, require_idle)
    }

    fn form_gate_except(
        &self,
        except: Option<AttemptHandle>,
        require_idle: bool,
    ) -> PublicationGate {
        self.form_gate_inner(except, require_idle, false)
    }

    /// Resume is the only path allowed to settle a pending pre-challenge
    /// recovery intent. It keeps every other publication precondition and
    /// drops only the pending-intent veto so a proven device generation can
    /// close the old intent.
    fn form_gate_for_resume(&self, require_idle: bool) -> PublicationGate {
        self.form_gate_inner(None, require_idle, true)
    }

    fn form_gate_inner(
        &self,
        except: Option<AttemptHandle>,
        require_idle: bool,
        allow_pending_recovery: bool,
    ) -> PublicationGate {
        let trusted = self.live_input_available()
            && self.committer.operating_output().is_some()
            && self.cleanup.is_healthy();
        let settled = self.deferred_cleanup.iter().all(SessionLease::is_closed)
            && !self.authority.has_unsettled_work_except(except)
            && !self.authority.has_pending_close()
            && (allow_pending_recovery || !self.authority.has_pending_recovery())
            && (!require_idle || (self.attempt.is_none() && self.pending_session.is_none()));
        PublicationGate { trusted, settled }
    }

    /// Show the initial safe surface and enter the Greeter. ADR-021 option A
    /// has no pre-login availability precheck: missing authentication or a
    /// session launcher never closes the form. Without a proven trusted input
    /// backend (C-71) the surface stays closed and never reports readiness.
    pub fn start(&mut self) -> Result<(), DisplayError> {
        let operating = self
            .committer
            .outputs()
            .iter()
            .copied()
            .find(|output| {
                output.width >= seatloom_core::greeter::MIN_WIDTH
                    && output.height >= seatloom_core::greeter::MIN_STATUS_HEIGHT
            })
            .map(|output| output.output_id);
        self.committer.set_operating_output(operating);
        if !self.config.input_available {
            self.view.set_unavailable();
            let state = self
                .committer
                .present_initial(&mut self.view, false, false)?;
            self.last_state = Some(state);
            self.register_consumer();
            return Ok(());
        }
        if operating.is_none() {
            self.view.set_insufficient_viewport();
            let state = self
                .committer
                .present_initial(&mut self.view, false, false)?;
            self.last_state = Some(state);
            self.register_consumer();
            return Ok(());
        }
        if !self.cleanup.is_healthy() {
            self.view.set_unavailable();
            let state = self
                .committer
                .present_initial(&mut self.view, false, false)?;
            self.last_state = Some(state);
            self.register_consumer();
            return Ok(());
        }
        let gate = self.form_gate(true);
        let reopen = if gate.allow() {
            self.bump_view_generation();
            self.view.reopen(None)
        } else {
            false
        };
        let state = if reopen {
            self.prepare_greeter_projection(true);
            if let Some(projection) = self.pending_projection_payload() {
                self.view
                    .set_account_projection(projection.0.clone(), projection.1, projection.2);
                if projection.3 {
                    self.view.arm_first_open_exception();
                }
            }
            self.pending_projection = None;
            self.view.set_ready();
            let state = self.committer.present_initial(&mut self.view, true, true)?;
            let (seat_generation, challenge) = self.committer.greeter_route();
            self.view.set_greeter_challenge(
                seat_generation,
                challenge.map(|(id, generation)| GreeterChallenge { id, generation }),
            );
            state
        } else {
            self.view.set_unavailable();
            self.set_challenge(None);
            let state = self
                .committer
                .present_initial(&mut self.view, false, false)?;
            if matches!(state, SeatState::Greeter | SeatState::Locked) {
                self.form_pending = Some(state);
            }
            state
        };
        self.last_state = Some(state);
        self.dirty = false;
        self.register_consumer();
        Ok(())
    }

    fn register_consumer(&mut self) {
        if self.consumer_token.is_none() {
            self.consumer_token = Some(self.commands.register_consumer());
        }
    }

    fn apply_command(&mut self, command: DisplayCommand) -> Result<(), DisplayCommand> {
        match command {
            DisplayCommand::Lock => {
                let gate = self.form_gate(true);
                let outcome = self.committer.commit_lock(&mut self.view, gate);
                if matches!(outcome, CommitOutcome::Busy) {
                    return Err(DisplayCommand::Lock);
                }
                self.apply_presented(outcome);
                Ok(())
            }
            DisplayCommand::Logout => {
                let gate = self.form_gate(true);
                let outcome = self.committer.commit_logout(&mut self.view, gate);
                if matches!(outcome, CommitOutcome::Busy) {
                    return Err(DisplayCommand::Logout);
                }
                self.apply_presented(outcome);
                Ok(())
            }
            DisplayCommand::Resume {
                device_reprobed,
                new_device_generation,
            } => {
                let proof = DeviceResumeProof {
                    device_reprobed,
                    new_device_generation,
                };
                let gate = self.form_gate_for_resume(true);
                let outcome = self.committer.commit_resume(&mut self.view, proof, gate);
                if matches!(outcome, CommitOutcome::Busy) {
                    return Err(DisplayCommand::Resume {
                        device_reprobed,
                        new_device_generation,
                    });
                }
                self.apply_presented(outcome);
                Ok(())
            }
            DisplayCommand::PlatformPause {
                device_generation,
                deadline,
                ack,
            } => {
                let mut report = self.committer.commit_cooperative_pause(deadline);
                report.device_generation = device_generation;
                // The platform answer is what must return on time, so it is
                // sent before blocking cleanup or form bookkeeping that can
                // outlive the original deadline.
                let _ = ack.send(report);
                self.seal_for_platform_pause();
                Ok(())
            }
            DisplayCommand::Authority(kind) => {
                let outcome = self.committer.try_commit_authority(kind);
                if matches!(outcome, CommitOutcome::Busy) {
                    return Err(DisplayCommand::Authority(kind));
                }
                self.apply_simple(outcome);
                Ok(())
            }
            DisplayCommand::VtYield {
                trusted_coverage_proven,
                stop_scan_proven,
            } => {
                let result = match &self.vt_commit {
                    Some(commit) => commit(trusted_coverage_proven, stop_scan_proven),
                    None => Err("unavailable"),
                };
                if result.is_ok() {
                    if let Some(state) = self.committer.try_state() {
                        self.last_state = Some(state);
                    }
                }
                Ok(())
            }
            DisplayCommand::Hotplug { layout_generation } => {
                let outcome = self.committer.commit_hotplug(layout_generation);
                if matches!(outcome, CommitOutcome::Busy) {
                    return Err(DisplayCommand::Hotplug { layout_generation });
                }
                self.apply_simple(outcome);
                Ok(())
            }
        }
    }

    fn process_commands(&mut self) {
        if let Some(token) = self.consumer_token {
            for command in self.commands.drain(token) {
                self.pending_commands.push_back(command);
            }
        }
        while let Some(command) = self.pending_commands.pop_front() {
            if let Err(command) = self.apply_command(command) {
                self.pending_commands.push_front(command);
                break;
            }
        }
    }

    fn apply_presented(&mut self, outcome: CommitOutcome<Presented>) {
        match outcome {
            CommitOutcome::Committed(presented) => {
                if let Some(retired) = presented.retired {
                    self.cleanup_retired(retired);
                }
                self.last_state = Some(presented.state);
                self.dirty = false;
                if presented.state == SeatState::Retiring {
                    self.retire_pending = true;
                }
                match presented.state {
                    SeatState::Greeter | SeatState::Locked => {
                        if self.view.phase() == GreeterPhase::Unavailable {
                            self.form_pending = Some(presented.state);
                        } else if matches!(
                            self.view.phase(),
                            GreeterPhase::Ready | GreeterPhase::Failed | GreeterPhase::Cancelled
                        ) {
                            self.form_pending = None;
                        }
                    }
                    _ => self.form_pending = None,
                }
            }
            CommitOutcome::Busy => {}
            CommitOutcome::Deferred => {
                self.dirty = true;
            }
            CommitOutcome::Rejected(_) => {
                self.view.set_unavailable();
                self.set_challenge(None);
                self.form_pending = self
                    .committer
                    .try_state()
                    .filter(|state| matches!(state, SeatState::Greeter | SeatState::Locked));
                self.dirty = true;
            }
            CommitOutcome::Uncertain(_) => {
                self.view.set_unavailable();
                self.set_challenge(None);
                self.form_pending = self
                    .committer
                    .try_state()
                    .filter(|state| matches!(state, SeatState::Greeter | SeatState::Locked));
                self.dirty = false;
            }
        }
    }

    fn apply_simple(&mut self, outcome: CommitOutcome<()>) {
        match outcome {
            CommitOutcome::Committed(()) => {}
            CommitOutcome::Busy => {}
            CommitOutcome::Deferred => {}
            CommitOutcome::Rejected(_) | CommitOutcome::Uncertain(_) => {
                let state = self.committer.try_state();
                self.view.set_unavailable();
                self.set_challenge(None);
                self.dirty = !matches!(state, Some(SeatState::Quarantined));
            }
        }
    }

    /// Withdraw the visible form and any in-flight attempt after a
    /// cooperative platform pause. The Seat is already Paused (proven) or
    /// isolated (unproven) and its terminal latch is sealed; nothing here may
    /// reopen an old challenge or start.
    fn seal_for_platform_pause(&mut self) {
        if self.attempt.is_some() {
            self.invalidate_attempt(Vec::new(), AttemptView::Expire);
        }
        if let Some(mut pending) = self.pending_session.take() {
            if let Some(mut ready) = pending.ready.take() {
                ready.terminate();
            }
            self.handoff_cleanup(pending.cleanup.take());
            self.committer.finish_pending_job(pending.job_id);
        }
        self.view.set_unavailable();
        self.set_challenge(None);
        self.form_pending = None;
        self.last_state = self.committer.try_state();
        self.dirty = false;
    }

    fn set_challenge(&mut self, challenge: Option<(u64, u32)>) {
        self.view
            .set_challenge(challenge.map(|(id, generation)| GreeterChallenge { id, generation }));
    }

    fn event_is_current(&self, event: &TrustedInputEvent) -> bool {
        if self.gate.effect_latch_sealed() || self.gate.force_sealed() {
            return false;
        }
        if self.committer.try_sealed() == Some(true) {
            return false;
        }
        if let Some(state) = self.committer.try_state() {
            if matches!(state, SeatState::Paused | SeatState::Quarantined) {
                return false;
            }
        } else if matches!(
            self.last_state,
            Some(SeatState::Paused) | Some(SeatState::Quarantined)
        ) {
            // The Engine lock is busy; a transient lock wait must not block
            // input to a form the trusted path still owns, while a known
            // stopped seat stays closed.
            return false;
        }
        self.view.challenge().is_some_and(|challenge| {
            event.challenge_id == challenge.id && event.challenge_generation == challenge.generation
        })
    }

    pub fn handle_event(&mut self, event: &TrustedInputEvent) {
        if !self.event_is_current(event) {
            return;
        }
        if event.kind == "key" {
            if matches!(event.code, 42 | 54) {
                self.shift = event.pressed;
                return;
            }
            if !event.pressed {
                return;
            }
            self.handle_key(event.code);
            return;
        }
        if event.kind == "button" && event.pressed {
            let Some(output) = self.committer.operating_output() else {
                return;
            };
            let Some(size) = self
                .committer
                .outputs()
                .iter()
                .find(|output_info| output_info.output_id == output)
                .copied()
            else {
                return;
            };
            let action = self.view.click(
                size.width,
                size.height,
                event.x.max(0) as u32,
                event.y.max(0) as u32,
            );
            if let Some(action) = action {
                self.apply_action(action);
            } else {
                self.dirty = true;
            }
        }
    }

    fn handle_key(&mut self, code: u32) {
        match code {
            1 => self.cancel_attempt(),
            103 | 105 => {
                if self.view.selector_move(-1) {
                    self.dirty = true;
                }
            }
            106 | 108 => {
                if self.view.selector_move(1) {
                    self.dirty = true;
                }
            }
            14 => {
                if self.view.backspace() {
                    self.dirty = true;
                }
            }
            15 => {
                if self.view.tab(self.shift) {
                    self.dirty = true;
                }
            }
            28 => {
                if let Some(action) = self.view.activate() {
                    self.apply_action(action);
                } else if self.view.can_submit() {
                    self.begin_authentication();
                }
            }
            _ => {
                if let Some(character) = key_character(code, self.shift) {
                    if self.view.type_char(character) {
                        self.dirty = true;
                    }
                }
            }
        }
    }

    fn apply_action(&mut self, action: GreeterAction) {
        match action {
            GreeterAction::Submit => self.begin_authentication(),
            GreeterAction::Cancel => self.cancel_attempt(),
        }
    }

    fn begin_authentication(&mut self) {
        self.enforce_attempt_status();
        if self.attempt.is_some() || !self.view.can_submit() {
            return;
        }
        if let Some(selected_ref) = self.view.selected_ref() {
            if let Some(history) = self.account_history.as_ref() {
                let (seat_generation, _) = self.committer.greeter_route();
                let view_generation = self.authority.view_generation();
                if !history.validate_selection(&selected_ref, seat_generation, view_generation) {
                    self.fail_acceptance_without_attempt();
                    return;
                }
            }
        }
        if !self.cleanup.is_healthy() {
            self.view.set_unavailable();
            self.set_challenge(None);
            self.dirty = true;
            return;
        }
        // The acceptance clock starts at the submission instant, before the
        // protected configuration readback runs on its own stalling task:
        // readback latency counts against the one configured deadline and is
        // never added to it.
        let submitted_at = self.committer.now();
        let fallback = self.static_submission_config();
        if self.config_source.is_none() {
            let Some(config) = fallback.clone() else {
                self.fail_acceptance_without_attempt();
                return;
            };
            if validate_submission_config(&config).is_err() {
                self.fail_acceptance_without_attempt();
                return;
            }
        }
        let fallback = fallback.unwrap_or_else(|| SubmissionConfig {
            generation: String::new(),
            login_accept_timeout: self.config.login_accept_timeout,
            pam_service: self.config.pam_service.clone(),
            fixed_entry: String::new(),
            user_session_entry: String::new(),
        });
        let Some(form_challenge) = self.view.challenge() else {
            self.fail_acceptance_without_attempt();
            return;
        };
        let form_attempt_id = self.view.attempt_id();
        let purpose = self.view.purpose();
        let view_generation = self.authority.view_generation();
        let Some(handle) = self.authority.begin_attempt(
            self.owner_token,
            AttemptSpec {
                seat_generation: None,
                view_generation,
                purpose,
                form_challenge,
                form_attempt_id,
                form_handle: self.view.handle(),
                submitted_at,
                initial_timeout: self.config.login_accept_timeout,
                initial_config: fallback.clone(),
            },
        ) else {
            self.view.set_unavailable();
            self.set_challenge(None);
            self.dirty = true;
            return;
        };
        let deadline = self.authority.deadline(handle).unwrap_or(submitted_at);
        self.attempt = Some(AttemptOwner {
            handle,
            view_generation,
            config: fallback.clone(),
            deadline,
            purpose,
            form_challenge,
            form_attempt_id,
            seat: None,
            authority_binding: None,
            phase: AttemptPhase::Verifying,
            binding: None,
            worker_pending: false,
            job_verified: false,
            deferred_result: None,
            cleanup: Vec::new(),
            withdraw_job: None,
            revoke: None,
            view_action: AttemptView::Expire,
            negative: None,
            success_seq: None,
            login_fact: None,
        });
        self.spawn_acceptance_monitor(handle, fallback, deadline, view_generation, form_attempt_id);
        self.enforce_attempt_status();
    }

    fn static_submission_config(&self) -> Option<SubmissionConfig> {
        if self.config.config_generation.is_empty() {
            None
        } else {
            Some(SubmissionConfig {
                generation: self.config.config_generation.clone(),
                login_accept_timeout: self.config.login_accept_timeout,
                pam_service: self.config.pam_service.clone(),
                fixed_entry: self
                    .config
                    .session_command
                    .as_ref()
                    .map(|path| path.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                user_session_entry: self
                    .config
                    .session_command
                    .as_ref()
                    .map(|path| path.to_string_lossy().into_owned())
                    .unwrap_or_default(),
            })
        }
    }

    /// The protected configuration readback, login-authority probe and Seat
    /// generation read run here, outside the display manager and deadline
    /// paths. Every return is re-adjudicated through the attempt handle.
    fn spawn_acceptance_monitor(
        &self,
        handle: AttemptHandle,
        fallback: SubmissionConfig,
        initial_deadline: Instant,
        view_generation: u64,
        form_attempt_id: u64,
    ) {
        let authority = self.authority.clone();
        let config_source = self.config_source.clone();
        let probe = self.acceptance_probe.clone();
        let attempt_probe = self.attempt_acceptance_probe.clone();
        let authority_proof = self.authority_proof.clone();
        let auth = self.auth.clone();
        let has_authenticator = self.has_authenticator;
        let cleanup = self.cleanup.clone();
        let engine = self.committer.engine();
        let seat_id = self.authority.seat_id();
        #[cfg(test)]
        let on_revoked = self.on_acceptance_revoked.clone();
        let _ = thread::Builder::new()
            .name("seatloom-acceptance".to_string())
            .spawn(move || {
                let notify_revoked = || {
                    #[cfg(test)]
                    if let Some(hook) = &on_revoked {
                        hook();
                    }
                };
                let invalidate_authority = || {
                    if authority_proof.is_some() {
                        if let Some(auth) = auth.as_ref() {
                            auth.invalidate_authority(form_attempt_id);
                        }
                    }
                };
                let mut established: Option<SubmissionConfig> = None;
                let mut last_deadline = initial_deadline;
                let mut deadline_monotonic_ns: Option<u64> = None;
                let mut seat_generation: Option<u32> = None;
                loop {
                    if !authority.is_live(handle) {
                        return;
                    }
                    let live = match &config_source {
                        Some(source) => source(),
                        None => Some(fallback.clone()),
                    };
                    if !authority.is_live(handle) {
                        return;
                    }
                    // The original deadline wins over a config mismatch
                    // reported at or after it.
                    if authority.now() >= last_deadline {
                        authority.revoke_pre_challenge(handle, Disposition::Expired);
                        invalidate_authority();
                        notify_revoked();
                        return;
                    }
                    let Some(config) = live else {
                        authority.revoke_pre_challenge(handle, Disposition::Rejected);
                        invalidate_authority();
                        notify_revoked();
                        return;
                    };
                    if validate_submission_config(&config).is_err() {
                        authority.revoke_pre_challenge(handle, Disposition::Rejected);
                        invalidate_authority();
                        notify_revoked();
                        return;
                    }
                    if let Some(bound) = &established {
                        if bound != &config {
                            if authority.now() >= last_deadline {
                                authority.revoke_pre_challenge(handle, Disposition::Expired);
                                invalidate_authority();
                                notify_revoked();
                                return;
                            }
                            authority.revoke_pre_challenge(handle, Disposition::Rejected);
                            invalidate_authority();
                            notify_revoked();
                            return;
                        }
                    } else {
                        match authority.establish_config(handle, config.clone()) {
                            Some(deadline) => {
                                established = Some(config.clone());
                                last_deadline = deadline;
                                deadline_monotonic_ns =
                                    Some(crate::authority::monotonic_ns_at(deadline));
                            }
                            None => return,
                        }
                    }
                    if authority.now() >= last_deadline {
                        authority.revoke_pre_challenge(handle, Disposition::Expired);
                        invalidate_authority();
                        notify_revoked();
                        return;
                    }
                    if !has_authenticator || !cleanup.is_healthy() {
                        authority.revoke_pre_challenge(handle, Disposition::Rejected);
                        invalidate_authority();
                        notify_revoked();
                        return;
                    }
                    let probe_result = match (&attempt_probe, &probe) {
                        (Some(probe), _) => probe(form_attempt_id),
                        (None, Some(probe)) => probe(),
                        (None, None) => AcceptanceProbeResult::Accepted,
                    };
                    if !authority.is_live(handle) {
                        return;
                    }
                    let deadline = authority.deadline(handle).unwrap_or(last_deadline);
                    if authority.now() >= deadline {
                        authority.revoke_pre_challenge(handle, Disposition::Expired);
                        invalidate_authority();
                        notify_revoked();
                        return;
                    }
                    match probe_result {
                        AcceptanceProbeResult::Pending => {
                            thread::sleep(Duration::from_millis(5));
                            continue;
                        }
                        AcceptanceProbeResult::Rejected(_) => {
                            authority.revoke_pre_challenge(handle, Disposition::Rejected);
                            invalidate_authority();
                            notify_revoked();
                            return;
                        }
                        AcceptanceProbeResult::Accepted => {
                            if !authority
                                .snapshot(handle)
                                .is_some_and(|snapshot| snapshot.accepted)
                            {
                                // Seat generation is part of the C-71-B1
                                // binding, fixed before the live authority
                                // proof; pending acceptance never waits behind
                                // a held Engine lock.
                                if seat_generation.is_none() {
                                    let Some(engine_guard) =
                                        crate::starter::lock_until_clock(&engine, deadline, || {
                                            authority.now()
                                        })
                                    else {
                                        authority
                                            .revoke_pre_challenge(handle, Disposition::Expired);
                                        invalidate_authority();
                                        notify_revoked();
                                        return;
                                    };
                                    let generation =
                                        engine_guard.system().lifecycle().seat_generation();
                                    drop(engine_guard);
                                    if !authority.attach_seat_generation(handle, generation) {
                                        authority
                                            .revoke_pre_challenge(handle, Disposition::Rejected);
                                        invalidate_authority();
                                        notify_revoked();
                                        return;
                                    }
                                    seat_generation = Some(generation);
                                }
                                let binding = AuthorityBinding {
                                    seat_id,
                                    seat_generation: seat_generation.expect("seat generation"),
                                    view_generation,
                                    attempt_id: form_attempt_id,
                                    config_generation: established
                                        .as_ref()
                                        .expect("established config")
                                        .generation
                                        .clone(),
                                    pam_service: established
                                        .as_ref()
                                        .expect("established config")
                                        .pam_service
                                        .clone(),
                                    deadline_monotonic_ns: deadline_monotonic_ns.expect("deadline"),
                                };
                                if let Some(proof) = &authority_proof {
                                    if !authority.attach_authority_binding(handle, binding.clone())
                                        && authority.authority_binding(handle).as_ref()
                                            != Some(&binding)
                                    {
                                        authority
                                            .revoke_pre_challenge(handle, Disposition::Rejected);
                                        invalidate_authority();
                                        notify_revoked();
                                        return;
                                    }
                                    match proof(&binding) {
                                        AcceptanceProbeResult::Pending => {
                                            thread::sleep(Duration::from_millis(5));
                                            continue;
                                        }
                                        AcceptanceProbeResult::Rejected(_) => {
                                            authority.revoke_pre_challenge(
                                                handle,
                                                Disposition::Rejected,
                                            );
                                            invalidate_authority();
                                            notify_revoked();
                                            return;
                                        }
                                        AcceptanceProbeResult::Accepted => {}
                                    }
                                }
                                let still_current = match &config_source {
                                    Some(source) => source().as_ref() == established.as_ref(),
                                    None => true,
                                };
                                if !still_current
                                    || !authority.is_live(handle)
                                    || authority.now() >= deadline
                                {
                                    authority.revoke_pre_challenge(handle, Disposition::Rejected);
                                    invalidate_authority();
                                    notify_revoked();
                                    return;
                                }
                                if !authority.mark_accepted(handle) {
                                    return;
                                }
                            }
                        }
                    }
                    thread::sleep(Duration::from_millis(10));
                }
            });
    }

    /// Sample the authoritative ledger without waiting for any dependency
    /// lock. A revoked/expired attempt clears the visible form immediately.
    fn enforce_attempt_status(&mut self) {
        let Some(attempt) = self.attempt.as_ref() else {
            return;
        };
        let handle = attempt.handle;
        let phase = attempt.phase;
        let deadline = attempt.deadline;
        self.authority.expire_if_due(handle);
        if matches!(phase, AttemptPhase::Verifying | AttemptPhase::Running)
            && self.committer.now() >= deadline
        {
            self.authority
                .revoke_pre_challenge(handle, Disposition::Expired);
        }
        let Some(snapshot) = self.authority.snapshot(handle) else {
            if matches!(phase, AttemptPhase::Verifying | AttemptPhase::Running) {
                self.invalidate_attempt(Vec::new(), AttemptView::Expire);
            }
            return;
        };
        if !matches!(phase, AttemptPhase::Verifying | AttemptPhase::Running) {
            return;
        }
        match snapshot.disposition {
            Some(Disposition::Denied) | Some(Disposition::Unavailable) => {}
            Some(Disposition::Cancelled) => {
                self.invalidate_attempt(Vec::new(), AttemptView::Cancel)
            }
            Some(Disposition::Suppress) => {
                self.invalidate_attempt(Vec::new(), AttemptView::Suppress)
            }
            Some(Disposition::Expired) => self.invalidate_attempt(Vec::new(), AttemptView::Expire),
            Some(Disposition::Rejected) => self.invalidate_attempt(Vec::new(), AttemptView::Reject),
            Some(Disposition::Stale) => self.invalidate_attempt(Vec::new(), AttemptView::Stale),
            None => {}
        }
    }

    fn poll_pending_acceptance(&mut self) {
        self.enforce_attempt_status();
        let Some(attempt) = self.attempt.as_ref() else {
            return;
        };
        if attempt.phase != AttemptPhase::Verifying {
            return;
        }
        let handle = attempt.handle;
        let Some(snapshot) = self.authority.snapshot(handle) else {
            return;
        };
        if !snapshot.accepted {
            return;
        }
        if let Some(attempt) = self.attempt.as_mut() {
            if let Some(config) = snapshot.config {
                attempt.config = config;
            }
            attempt.deadline = snapshot.deadline;
            if let Some(seat_generation) = snapshot.seat_generation {
                attempt.seat = Some(SeatBinding {
                    seat_id: self.authority.seat_id(),
                    seat_generation,
                });
            }
            attempt.authority_binding = snapshot.authority_binding.clone();
        }
        self.start_accepted_auth(false);
    }

    /// A submission failed acceptance before any authentication challenge was
    /// issued and before any secret was delivered to the login authority. Seal
    /// the current form generation first, then rotate only the Greeter's form
    /// input challenge (never entering `Authenticating`) and reopen a fresh
    /// form generation with the generic login-unavailable notice.
    fn fail_acceptance_without_attempt(&mut self) {
        let purpose = self.view.purpose();
        self.drop_acceptance();
        if purpose == GreeterPurpose::Login {
            let _ = self
                .authority
                .seal_form_for_recovery(self.view.handle(), PendingRecoveryKind::LoginUnavailable);
            self.form_pending = None;
            if let Some(state) = self.committer.try_state() {
                self.last_state = Some(state);
            }
            self.dirty = true;
            self.recover_pending_form();
            return;
        }
        let _ = self.authority.close_form(self.view.handle());
        let gate = self.form_gate(false);
        let challenge = if gate.allow() {
            let engine_handle = self.committer.engine();
            let Ok(mut engine) = engine_handle.try_lock() else {
                self.form_pending = self
                    .committer
                    .try_state()
                    .filter(|state| matches!(state, SeatState::Greeter | SeatState::Locked));
                self.dirty = true;
                return;
            };
            let any_quarantined = self
                .committer
                .outputs()
                .iter()
                .any(|output| engine.is_output_quarantined(output.output_id));
            let trusted = !any_quarantined
                && !self.gate.effect_latch_sealed()
                && !engine.system().lifecycle().effects_sealed();
            if !trusted {
                None
            } else if purpose == GreeterPurpose::Unlock {
                if engine.system().state() == SeatState::Locked {
                    let _ = engine.unlock_failed();
                    engine.system().trusted_challenge()
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };
        if challenge.is_some() && gate.allow() && self.view.reopen(None) {
            if purpose == GreeterPurpose::Unlock {
                self.view.set_purpose(GreeterPurpose::Unlock);
            }
            self.view.show_login_unavailable();
            self.set_challenge(challenge);
            self.form_pending = None;
        } else {
            self.form_pending = self
                .committer
                .try_state()
                .filter(|state| matches!(state, SeatState::Greeter | SeatState::Locked));
        }
        if let Some(state) = self.committer.try_state() {
            self.last_state = Some(state);
        }
        self.dirty = true;
    }

    fn start_accepted_auth(&mut self, block: bool) {
        let Some(attempt) = self.attempt.as_ref() else {
            return;
        };
        if attempt.phase != AttemptPhase::Verifying {
            return;
        }
        if self.authority.view_generation() != attempt.view_generation {
            self.authority
                .revoke_pre_challenge(attempt.handle, Disposition::Stale);
            self.invalidate_attempt(Vec::new(), AttemptView::Stale);
            return;
        }
        let config = attempt.config.clone();
        let deadline = attempt.deadline;
        let purpose = attempt.purpose;
        let form_challenge = attempt.form_challenge;
        let form_attempt_id = attempt.form_attempt_id;
        let handle = attempt.handle;
        let authority_binding = attempt.authority_binding.clone();
        if self.authority_proof.is_some() && authority_binding.is_none() {
            self.authority
                .revoke_pre_challenge(handle, Disposition::Rejected);
            self.invalidate_attempt(Vec::new(), AttemptView::Reject);
            return;
        }
        if self.config_source.is_some() {
            let current = self.config_source.as_ref().and_then(|source| source());
            if current.as_ref() != Some(&config) {
                self.authority
                    .revoke_pre_challenge(handle, Disposition::Stale);
                self.invalidate_attempt(Vec::new(), AttemptView::Stale);
                return;
            }
        }
        if let Some(binding) = &authority_binding {
            let live = self
                .auth
                .as_ref()
                .is_some_and(|auth| auth.verify_authority(binding));
            if !live {
                self.authority
                    .revoke_pre_challenge(handle, Disposition::Rejected);
                self.invalidate_attempt(Vec::new(), AttemptView::Reject);
                return;
            }
        }
        let Some(form_account) = self.authority.frozen_account(handle) else {
            self.authority
                .revoke_pre_challenge(handle, Disposition::Stale);
            self.invalidate_attempt(Vec::new(), AttemptView::Stale);
            return;
        };
        let Some(seat) = attempt.seat else {
            self.authority
                .revoke_pre_challenge(attempt.handle, Disposition::Expired);
            self.invalidate_attempt(Vec::new(), AttemptView::Expire);
            return;
        };
        let view_generation = attempt.view_generation;
        let binding = SubmitAuthBinding {
            deadline,
            seat,
            purpose,
            form_challenge,
            attempt_id: form_attempt_id,
            account: form_account.clone(),
            config: config.clone(),
            handle: Some(handle),
            view_generation,
        };
        let authority_live: Option<Box<dyn Fn() -> bool>> = authority_binding.as_ref().map(|ab| {
            let ab = ab.clone();
            let auth = self.auth.clone();
            Box::new(move || auth.as_ref().is_some_and(|auth| auth.verify_authority(&ab)))
                as Box<dyn Fn() -> bool>
        });
        let _ = block;
        let outcome = self.committer.commit_begin_auth_nonblocking(
            &mut self.view,
            &binding,
            Some(&self.authority),
            None,
            authority_live.as_deref(),
        );
        match outcome {
            crate::effect::BeginAuthOutcome::Started(start) => {
                let unlock = start.job.purpose == GreeterPurpose::Unlock;
                let result_binding = AuthResultBinding {
                    deadline,
                    seat,
                    job_id: start.job.id,
                    challenge_id: start.job.challenge_id,
                    challenge_generation: start.job.challenge_generation,
                    attempt_id: start.job.attempt_id,
                    unlock,
                    handle,
                };
                let recorded = self.authority.record_binding(handle, result_binding);
                let probe = self.acceptance_probe.clone();
                let attempt_probe = self.attempt_acceptance_probe.clone();
                let has_authenticator = self.has_authenticator;
                let sent = if let Some(attempt) = self.attempt.as_mut() {
                    attempt.phase = AttemptPhase::Running;
                    attempt.binding = Some(result_binding);
                    attempt.job_verified = true;
                    if !unlock && attempt.success_seq.is_none() {
                        attempt.success_seq = self
                            .account_history
                            .as_ref()
                            .and_then(|history| history.allocate_success_seq());
                    }
                    if recorded {
                        if let Some(starter) = &self.starter {
                            starter.try_send(StartRequest::Auth {
                                job_id: start.job.id,
                                handle,
                                binding: crate::starter::StartBinding {
                                    config: config.clone(),
                                    deadline,
                                    seat,
                                    view_generation,
                                    purpose,
                                    form_challenge,
                                    attempt_id: form_attempt_id,
                                    account: form_account,
                                    authority_binding: authority_binding.clone(),
                                    probe: Some(Arc::new(move || {
                                        if !has_authenticator {
                                            return AcceptanceProbeResult::Rejected(
                                                "login authority unavailable",
                                            );
                                        }
                                        match &attempt_probe {
                                            Some(probe) => probe(form_attempt_id),
                                            None => match &probe {
                                                Some(probe) => probe(),
                                                None => AcceptanceProbeResult::Accepted,
                                            },
                                        }
                                    })),
                                },
                            })
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                } else {
                    false
                };
                if let Some(attempt) = self.attempt.as_mut() {
                    attempt.worker_pending = sent;
                }
                if !recorded || !sent {
                    self.authority.worker_finished(handle);
                }
                if let Some(state) = self.committer.try_state() {
                    self.last_state = Some(state);
                }
                self.dirty = true;
                if !sent {
                    self.authority
                        .revoke_pre_challenge(handle, Disposition::Rejected);
                    self.invalidate_attempt(Vec::new(), AttemptView::Reject);
                }
            }
            crate::effect::BeginAuthOutcome::Deferred => {
                self.dirty = true;
            }
            crate::effect::BeginAuthOutcome::Expired => {
                self.authority
                    .revoke_pre_challenge(handle, Disposition::Expired);
                self.invalidate_attempt(Vec::new(), AttemptView::Expire);
            }
            crate::effect::BeginAuthOutcome::Stale => {
                self.authority
                    .revoke_pre_challenge(handle, Disposition::Stale);
                self.invalidate_attempt(Vec::new(), AttemptView::Stale);
            }
            crate::effect::BeginAuthOutcome::Rejected(_) => {
                self.authority
                    .revoke_pre_challenge(handle, Disposition::Rejected);
                self.invalidate_attempt(Vec::new(), AttemptView::Reject);
            }
            crate::effect::BeginAuthOutcome::Uncertain(_) => {
                self.authority.revoke(handle, Disposition::Suppress);
                self.invalidate_attempt(Vec::new(), AttemptView::Suppress);
                self.view.set_unavailable();
                self.set_challenge(None);
                self.dirty = false;
            }
        }
    }

    /// Invalidate the current owner atomically: clear the visible form (or
    /// keep the cancelled form), record the exact job/challenge this attempt
    /// obtained and keep every resource with the owner. No PAM close, Engine
    /// lock wait or new challenge happens here.
    fn invalidate_attempt(&mut self, extra_resources: Vec<SessionLease>, view_action: AttemptView) {
        let Some(mut attempt) = self.attempt.take() else {
            self.handoff_resources(extra_resources);
            return;
        };
        if self.authority_proof.is_some() && attempt.authority_binding.is_some() {
            if let Some(auth) = self.auth.as_ref() {
                auth.invalidate_authority(attempt.form_attempt_id);
            }
        }
        if matches!(
            attempt.phase,
            AttemptPhase::Invalidated | AttemptPhase::Settling
        ) {
            attempt.add_resources(extra_resources);
            self.attempt = Some(attempt);
            self.drive_attempt_owner();
            return;
        }
        let disposition = match view_action {
            AttemptView::Expire => Disposition::Expired,
            AttemptView::Cancel => Disposition::Cancelled,
            AttemptView::Suppress => Disposition::Suppress,
            AttemptView::Reject => Disposition::Rejected,
            AttemptView::Stale => Disposition::Stale,
        };
        if attempt.purpose == GreeterPurpose::Login && attempt.binding.is_none() {
            self.authority
                .revoke_pre_challenge(attempt.handle, disposition);
        } else {
            self.authority.revoke(attempt.handle, disposition);
        }
        attempt.phase = AttemptPhase::Invalidated;
        attempt.view_action = view_action;
        if let Some(binding) = attempt.binding {
            attempt.withdraw_job = Some(binding.job_id);
            attempt.revoke = Some(binding);
        }
        if let Some(mut result) = attempt.deferred_result.take() {
            attempt.add_cleanup(result.take_cleanup());
        }
        attempt.add_resources(extra_resources);
        // Close the visible form before taking any dependency lock: old input
        // and old challenges are unreachable from this point on.
        if view_action != AttemptView::Cancel {
            self.view.set_unavailable();
        }
        self.set_challenge(None);
        self.dirty = true;
        self.attempt = Some(attempt);
        self.drive_attempt_owner();
    }

    /// Drive one invalidated attempt without blocking. The original job is
    /// checked and withdrawn, the challenge is revoked only when the original
    /// Seat/generation, job and challenge all match, and resources are handed
    /// to the single cleanup executor. The form stays closed until the worker
    /// stopped, the job is gone, the exact challenge was disposed of and every
    /// close was confirmed.
    fn drive_attempt_owner(&mut self) {
        let Some(mut attempt) = self.attempt.take() else {
            return;
        };
        if !matches!(
            attempt.phase,
            AttemptPhase::Invalidated | AttemptPhase::Settling
        ) {
            self.attempt = Some(attempt);
            return;
        }
        if let Some(job_id) = attempt.withdraw_job {
            match self.committer.jobs().try_lock() {
                Err(_) => {}
                Ok(mut jobs) => {
                    let matches = jobs.get(job_id).is_some_and(|job| {
                        let Some(binding) = attempt.binding else {
                            return false;
                        };
                        job.auth.as_ref().is_some_and(|auth| {
                            auth.id == binding.job_id
                                && auth.attempt_id == binding.attempt_id
                                && auth.challenge_id == binding.challenge_id
                                && auth.challenge_generation == binding.challenge_generation
                                && auth.purpose == attempt.purpose
                                && auth.deadline == attempt.deadline
                        })
                    });
                    let present = jobs.get(job_id).is_some();
                    if present {
                        jobs.mark_stale(job_id);
                        jobs.finish(job_id);
                    }
                    if matches || (!present && attempt.job_verified) {
                        // The exact job owned by this attempt was withdrawn.
                    } else {
                        attempt.revoke = None;
                        self.authority.clear_revoke(attempt.handle);
                    }
                    attempt.withdraw_job = None;
                    self.authority.clear_withdraw(attempt.handle);
                }
            }
        }
        if attempt.withdraw_job.is_none() {
            if let Some(revoke) = attempt.revoke {
                let engine_handle = self.committer.engine();
                match engine_handle.try_lock() {
                    Err(_) => {}
                    Ok(mut engine) => {
                        let seat_ok = engine.seat_id() == revoke.seat.seat_id
                            && engine.system().lifecycle().seat_generation()
                                == revoke.seat.seat_generation;
                        let challenge_ok = engine.system().trusted_challenge()
                            == Some((revoke.challenge_id, revoke.challenge_generation));
                        if seat_ok && challenge_ok {
                            if revoke.unlock {
                                if engine.system().state() == SeatState::Locked {
                                    let _ = engine.unlock_failed();
                                }
                            } else if engine.system().state() == SeatState::Authenticating {
                                let _ = engine.authentication_failed();
                            }
                        }
                        attempt.revoke = None;
                        self.authority.clear_revoke(attempt.handle);
                    }
                };
            }
        }
        for lease in &attempt.cleanup {
            lease.release();
        }
        let cleanup_done = attempt.cleanup.iter().all(SessionLease::is_closed)
            && !self.authority.attempt_resources_open(attempt.handle);
        let worker_active = self
            .authority
            .snapshot(attempt.handle)
            .is_some_and(|snapshot| snapshot.worker_active);
        let settled = !attempt.worker_pending
            && !worker_active
            && attempt.withdraw_job.is_none()
            && attempt.revoke.is_none()
            && cleanup_done;
        if settled {
            if self.settle_attempt_view(&attempt) {
                self.finish_settled_attempt(attempt.handle);
                self.recover_pending_form();
                return;
            }
            attempt.phase = AttemptPhase::Settling;
            self.authority.mark_settling(attempt.handle);
            self.attempt = Some(attempt);
            return;
        }
        attempt.phase = if !cleanup_done || attempt.has_inflight_cleanup() {
            AttemptPhase::Settling
        } else {
            AttemptPhase::Invalidated
        };
        if attempt.phase == AttemptPhase::Settling {
            self.authority.mark_settling(attempt.handle);
        }
        self.attempt = Some(attempt);
    }

    fn finish_settled_attempt(&mut self, handle: AttemptHandle) {
        self.authority.mark_settled(handle);
        self.authority.clear_settled_attempt(handle);
        self.authority.reap();
    }

    /// Dispose of attempts adopted from a previous display-manager generation
    /// for this Seat. The ledger record outlives the dropped manager, so the
    /// exact job/challenge are withdrawn and the original worker's close
    /// completion is observed before a fillable form can be published.
    fn drive_orphans(&mut self) {
        if self.orphans.is_empty() {
            return;
        }
        let mut remaining = Vec::new();
        for orphan in std::mem::take(&mut self.orphans) {
            let handle = orphan.handle;
            let Some(snapshot) = self.authority.snapshot(handle) else {
                continue;
            };
            let mut blocked = false;
            let mut withdraw = snapshot.withdraw_job;
            if let Some(job_id) = withdraw {
                match self.committer.jobs().try_lock() {
                    Err(_) => blocked = true,
                    Ok(mut jobs) => {
                        let matches = jobs.get(job_id).is_some_and(|job| {
                            let Some(binding) = snapshot.binding else {
                                return false;
                            };
                            job.auth.as_ref().is_some_and(|auth| {
                                auth.id == binding.job_id
                                    && auth.attempt_id == binding.attempt_id
                                    && auth.challenge_id == binding.challenge_id
                                    && auth.challenge_generation == binding.challenge_generation
                                    && auth.purpose == snapshot.purpose
                                    && auth.deadline == binding.deadline
                            })
                        });
                        if jobs.get(job_id).is_some() {
                            jobs.mark_stale(job_id);
                            jobs.finish(job_id);
                        }
                        if !matches {
                            self.authority.clear_revoke(handle);
                        }
                        self.authority.clear_withdraw(handle);
                        withdraw = None;
                    }
                }
            }
            if !blocked && withdraw.is_none() {
                if let Some(snapshot) = self.authority.snapshot(handle) {
                    if let Some(revoke) = snapshot.revoke {
                        let engine_handle = self.committer.engine();
                        let locked = engine_handle.try_lock();
                        match locked {
                            Err(_) => blocked = true,
                            Ok(mut engine) => {
                                let seat_ok = engine.seat_id() == revoke.seat.seat_id
                                    && engine.system().lifecycle().seat_generation()
                                        == revoke.seat.seat_generation;
                                let challenge_ok = engine.system().trusted_challenge()
                                    == Some((revoke.challenge_id, revoke.challenge_generation));
                                if seat_ok && challenge_ok {
                                    if revoke.unlock {
                                        if engine.system().state() == SeatState::Locked {
                                            let _ = engine.unlock_failed();
                                        }
                                    } else if engine.system().state() == SeatState::Authenticating {
                                        let _ = engine.authentication_failed();
                                    }
                                }
                                self.authority.clear_revoke(handle);
                            }
                        }
                    }
                }
            }
            let snapshot = self.authority.snapshot(handle);
            let disposed = !blocked
                && snapshot.as_ref().is_some_and(|snapshot| {
                    snapshot.withdraw_job.is_none()
                        && snapshot.revoke.is_none()
                        && !snapshot.worker_active
                        && !self.authority.attempt_resources_open(handle)
                });
            if disposed {
                self.finish_settled_attempt(handle);
            } else {
                remaining.push(orphan);
            }
        }
        self.orphans = remaining;
    }

    /// Publish the settled form only when the trusted path still holds.
    /// Returns false when the Engine lock is unavailable so the owner stays
    /// retained and a later poll retries without reopening the form early.
    fn settle_attempt_view(&mut self, attempt: &AttemptOwner) -> bool {
        if self.authority.has_pending_recovery() {
            if let Some(state) = self.committer.try_state() {
                self.last_state = Some(state);
            }
            self.form_pending = None;
            self.dirty = true;
            return true;
        }
        match attempt.view_action {
            AttemptView::Suppress => {
                self.view.set_unavailable();
                self.set_challenge(None);
                self.form_pending = None;
                self.dirty = true;
                return true;
            }
            AttemptView::Expire
            | AttemptView::Cancel
            | AttemptView::Reject
            | AttemptView::Stale => {}
        }
        let engine_handle = self.committer.engine();
        let Ok(mut engine) = engine_handle.try_lock() else {
            return false;
        };
        let gate = self.form_gate_except(Some(attempt.handle), true);
        let input_available = self.live_input_available();
        let mut state = engine.system().state();
        let mut challenge = engine.system().trusted_challenge();
        let seat_generation = engine.system().lifecycle().seat_generation();
        let any_quarantined = self
            .committer
            .outputs()
            .iter()
            .any(|output| engine.is_output_quarantined(output.output_id));
        let seat_current = attempt.binding.is_none_or(|binding| {
            engine.seat_id() == binding.seat.seat_id
                && engine.system().lifecycle().seat_generation() == binding.seat.seat_generation
        });
        let expected_state = if attempt.purpose == GreeterPurpose::Unlock {
            SeatState::Locked
        } else {
            SeatState::Greeter
        };
        let trusted = gate.allow()
            && input_available
            && self.committer.operating_output().is_some()
            && !any_quarantined
            && !self.gate.effect_latch_sealed()
            && seat_current
            && !engine.system().lifecycle().effects_sealed();
        let owns_form_challenge = engine.system().trusted_challenge()
            == Some((attempt.form_challenge.id, attempt.form_challenge.generation));
        if trusted
            && state == expected_state
            && attempt.binding.is_none()
            && owns_form_challenge
            && matches!(
                attempt.view_action,
                AttemptView::Reject | AttemptView::Cancel
            )
        {
            if attempt.purpose == GreeterPurpose::Unlock {
                if state == SeatState::Locked {
                    let _ = engine.unlock_failed();
                }
            } else if state == SeatState::Greeter {
                let _ = engine.system_mut().rotate_greeter_challenge(
                    seat_generation,
                    (attempt.form_challenge.id, attempt.form_challenge.generation),
                );
            }
            state = engine.system().state();
            challenge = engine.system().trusted_challenge();
        }
        let allow_form = trusted
            && state == expected_state
            && challenge.is_some()
            && self.view.reopen(Some(attempt.handle));
        if allow_form {
            if attempt.view_action != AttemptView::Cancel {
                self.view.show_login_unavailable();
            }
            self.view.set_greeter_challenge(
                seat_generation,
                challenge.map(|(id, generation)| GreeterChallenge { id, generation }),
            );
            self.form_pending = None;
        } else {
            self.view.set_unavailable();
            self.set_challenge(None);
            self.form_pending =
                matches!(state, SeatState::Greeter | SeatState::Locked).then_some(state);
        }
        self.last_state = Some(state);
        self.dirty = true;
        true
    }

    fn handoff_cleanup(&mut self, lease: Option<SessionLease>) {
        if let Some(lease) = lease {
            self.authority.track_blocking_resource(lease.observer());
            lease.release();
            self.deferred_cleanup.push(lease);
        }
        self.drive_deferred_cleanup();
    }

    fn handoff_resources(&mut self, leases: Vec<SessionLease>) {
        for lease in leases {
            self.authority.track_blocking_resource(lease.observer());
            lease.release();
            self.deferred_cleanup.push(lease);
        }
        self.drive_deferred_cleanup();
    }

    fn drive_deferred_cleanup(&mut self) {
        for lease in &self.deferred_cleanup {
            lease.release();
        }
        self.deferred_cleanup.retain(|lease| !lease.is_closed());
        self.authority.reap();
    }

    /// Consume a recorded recovery intent through the single Engine-backed
    /// entry. Cleanup, trusted input, presentation and safety gates must all
    /// be clear; any contention or unproven route keeps the form sealed and
    /// leaves the pending intent untouched for a later poll.
    fn recover_pending_form(&mut self) -> bool {
        if !self.authority.has_pending_recovery()
            || !self.authority.is_current_owner(self.owner_token)
            || self.attempt.is_some()
            || self.pending_session.is_some()
            || self.gate.effect_latch_sealed()
            || self.gate.force_sealed()
            || !self.live_input_available()
            || self.committer.operating_output().is_none()
            || !self.cleanup.is_healthy()
            || !self.deferred_cleanup.iter().all(SessionLease::is_closed)
            || self.authority.has_unsettled_work_except(None)
            || self.authority.has_pending_close()
        {
            return false;
        }
        let engine_handle = self.committer.engine();
        let Ok(mut engine) = engine_handle.try_lock() else {
            return false;
        };
        if engine.seat_id() != self.authority.seat_id()
            || engine.system().state() != SeatState::Greeter
            || engine.system().lifecycle().effects_sealed()
            || self
                .committer
                .outputs()
                .iter()
                .any(|output| engine.is_output_quarantined(output.output_id))
        {
            return false;
        }
        let Some(handle) = self
            .authority
            .commit_pending_recovery(self.owner_token, &mut engine)
        else {
            return false;
        };
        drop(engine);
        self.view = FormView::new(self.authority.clone(), handle);
        self.form_pending = None;
        self.last_state = Some(SeatState::Greeter);
        self.dirty = true;
        true
    }

    fn cleanup_retired(&mut self, retired: Retired) {
        if let Some(mut session) = retired.session {
            session.terminate();
        }
        self.handoff_cleanup(retired.cleanup);
    }

    fn live_input_available(&self) -> bool {
        self.input_probe
            .as_ref()
            .map(|probe| probe())
            .unwrap_or(self.input_available_now)
    }

    /// Drop the acceptance object and reclaim any result it retained.
    fn drop_acceptance(&mut self) {
        if self.attempt.is_some() {
            self.invalidate_attempt(Vec::new(), AttemptView::Suppress);
        }
    }

    fn cancel_attempt(&mut self) {
        if self.attempt.as_ref().is_some_and(|attempt| {
            matches!(
                attempt.phase,
                AttemptPhase::Invalidated | AttemptPhase::Settling
            )
        }) {
            return;
        }
        let had_attempt = self.attempt.is_some();
        let purpose = self.view.purpose();
        let pending_session = self.pending_session.take();
        let pre_challenge_login = purpose == GreeterPurpose::Login
            && self.view.challenge().is_some()
            && self
                .attempt
                .as_ref()
                .is_none_or(|attempt| attempt.binding.is_none());
        if pre_challenge_login {
            self.pending_session = pending_session;
            if had_attempt {
                let handle = self.attempt.as_ref().expect("attempt").handle;
                self.authority
                    .revoke_pre_challenge(handle, Disposition::Cancelled);
                self.invalidate_attempt(Vec::new(), AttemptView::Cancel);
            } else {
                let _ = self
                    .authority
                    .seal_form_for_recovery(self.view.handle(), PendingRecoveryKind::Cancelled);
                self.form_pending = None;
                self.dirty = true;
            }
            if let Some(pending) = self.pending_session.take() {
                if self.committer.finish_pending_job(pending.job_id) {
                    if let Some(mut ready) = pending.ready {
                        ready.terminate();
                    }
                    self.handoff_cleanup(pending.cleanup);
                } else {
                    self.pending_session = Some(pending);
                }
            }
            self.recover_pending_form();
            self.dirty = true;
            return;
        }
        let old_challenge = self.view.challenge();
        if !self.view.cancel() {
            self.drop_acceptance();
            self.pending_session = pending_session;
            return;
        }
        if had_attempt {
            self.invalidate_attempt(Vec::new(), AttemptView::Cancel);
        } else {
            let gate = self.form_gate(false);
            let rotated = if gate.allow() {
                let engine_handle = self.committer.engine();
                let locked = engine_handle.try_lock();
                if let Ok(mut engine) = locked {
                    let seat_generation = engine.system().lifecycle().seat_generation();
                    let any_quarantined = self
                        .committer
                        .outputs()
                        .iter()
                        .any(|output| engine.is_output_quarantined(output.output_id));
                    let trusted = !any_quarantined
                        && !self.gate.effect_latch_sealed()
                        && !engine.system().lifecycle().effects_sealed();
                    if !trusted {
                        None
                    } else if purpose == GreeterPurpose::Unlock {
                        if engine.system().state() == SeatState::Locked {
                            let _ = engine.unlock_failed();
                            engine.system().trusted_challenge()
                        } else {
                            None
                        }
                    } else if engine.system().state() == SeatState::Greeter {
                        if let Some(old) = old_challenge {
                            let seat_generation = engine.system().lifecycle().seat_generation();
                            let step = engine.system_mut().rotate_greeter_challenge(
                                seat_generation,
                                (old.id, old.generation),
                            );
                            if step.reason.is_none() {
                                engine.system().trusted_challenge()
                            } else {
                                None
                            }
                        } else {
                            engine.system().trusted_challenge()
                        }
                    } else {
                        None
                    }
                    .map(|challenge| (seat_generation, challenge))
                } else {
                    None
                }
            } else {
                None
            };
            if let Some((seat_generation, challenge)) = rotated {
                if !gate.allow() {
                    self.form_pending = self
                        .committer
                        .try_state()
                        .filter(|state| matches!(state, SeatState::Greeter | SeatState::Locked));
                } else if self.view.reopen(None) {
                    if purpose == GreeterPurpose::Unlock {
                        self.view.set_purpose(GreeterPurpose::Unlock);
                    }
                    self.view.set_greeter_challenge(
                        seat_generation,
                        Some(GreeterChallenge {
                            id: challenge.0,
                            generation: challenge.1,
                        }),
                    );
                    self.form_pending = None;
                } else {
                    self.form_pending = self
                        .committer
                        .try_state()
                        .filter(|state| matches!(state, SeatState::Greeter | SeatState::Locked));
                }
            } else {
                self.form_pending = self
                    .committer
                    .try_state()
                    .filter(|state| matches!(state, SeatState::Greeter | SeatState::Locked));
            }
        }
        if let Some(pending) = pending_session {
            if self.committer.finish_pending_job(pending.job_id) {
                if let Some(mut ready) = pending.ready {
                    ready.terminate();
                }
                self.handoff_cleanup(pending.cleanup);
            } else {
                self.pending_session = Some(pending);
            }
        }
        self.dirty = true;
    }

    fn expire_due_attempt(&mut self) {
        self.enforce_attempt_status();
    }

    fn try_any_output_quarantined(&self) -> Option<bool> {
        for output in self.committer.outputs() {
            match self.committer.try_is_output_quarantined(output.output_id) {
                Some(true) => return Some(true),
                Some(false) => {}
                None => return None,
            }
        }
        Some(false)
    }

    fn retry_form_or_resume(&mut self) {
        let Some(state) = self.committer.try_state() else {
            return;
        };
        if state == SeatState::Paused {
            // The accepted resume ticket in the Engine is the authority for
            // continuing; any instance can discover it after taking over.
            // `None` means the Engine lock was busy, not that the ticket is
            // absent, so the paused seat, sealed form and pending intent stay
            // untouched for a later poll.
            let Some(device_generation) = self.committer.try_pending_resume_generation() else {
                return;
            };
            let Some(device_generation) = device_generation else {
                return;
            };
            let gate = self.form_gate_for_resume(true);
            if !gate.allow() {
                return;
            }
            // Consume the already accepted ticket: no second device enable,
            // reprobe or `resume_prepare` is synthesized from this retry.
            match self.committer.commit_resume(
                &mut self.view,
                DeviceResumeProof {
                    device_reprobed: false,
                    new_device_generation: device_generation,
                },
                gate,
            ) {
                CommitOutcome::Committed(presented) => {
                    self.apply_presented(CommitOutcome::Committed(presented));
                }
                CommitOutcome::Busy | CommitOutcome::Deferred => {}
                CommitOutcome::Rejected(_) => {
                    // Keep the ticket, sealed form and pending intent for a
                    // later retry; only the presentation stays closed.
                    self.view.set_unavailable();
                    self.set_challenge(None);
                    self.dirty = true;
                }
                CommitOutcome::Uncertain(_) => {
                    self.view.set_unavailable();
                    self.set_challenge(None);
                    self.dirty = false;
                }
            }
            return;
        }
        let Some(target) = self.form_pending else {
            return;
        };
        if !matches!(target, SeatState::Greeter | SeatState::Locked) {
            self.form_pending = None;
            return;
        }
        if state != target {
            if !matches!(state, SeatState::Greeter | SeatState::Locked) {
                self.form_pending = None;
            }
            return;
        }
        if self.attempt.is_some() || self.pending_session.is_some() {
            return;
        }
        let gate = self.form_gate(true);
        if !gate.allow() {
            return;
        }
        match self
            .committer
            .commit_state_presentation(&mut self.view, target, gate)
        {
            CommitOutcome::Committed(presented) => {
                self.apply_presented(CommitOutcome::Committed(presented));
            }
            CommitOutcome::Busy | CommitOutcome::Deferred => {}
            CommitOutcome::Rejected(_) | CommitOutcome::Uncertain(_) => {
                self.view.set_unavailable();
                self.set_challenge(None);
                self.dirty = true;
            }
        }
    }

    pub fn poll(&mut self) -> bool {
        self.committer
            .set_timeouts(self.config.auth_timeout, self.config.preparation_timeout);
        // The deadline is sampled before any other work and without waiting
        // for any Engine/job/effect gate: an elapsed original acceptance
        // immediately invalidates, clears the form and seals submission.
        self.expire_due_attempt();
        self.drive_orphans();
        self.poll_input_probe();
        self.poll_pending_acceptance();
        self.drive_attempt_owner();
        self.drive_deferred_cleanup();
        self.process_commands();
        self.drive_attempt_owner();
        self.drive_orphans();
        self.drive_deferred_cleanup();
        self.recover_pending_form();
        let events: Vec<TrustedInputEvent> = {
            let mut queue = self.trusted.lock().expect("trusted input lock");
            std::mem::take(&mut *queue)
        };
        if events.is_empty() || self.committer.try_state().is_some() {
            for event in &events {
                self.handle_event(event);
            }
        } else {
            let mut queue = self.trusted.lock().expect("trusted input lock");
            queue.extend(events);
        }
        self.drain_starter_events();
        self.poll_pending_auth();
        self.drive_attempt_owner();
        self.drive_orphans();
        self.drive_deferred_cleanup();
        if let Some(quarantined) = self.try_any_output_quarantined() {
            if quarantined
                && !matches!(
                    self.view.phase(),
                    GreeterPhase::Unavailable | GreeterPhase::InsufficientViewport
                )
            {
                self.view.set_unavailable();
                self.invalidate_attempt(Vec::new(), AttemptView::Expire);
                self.dirty = true;
            }
        }
        self.retry_form_or_resume();
        self.poll_session();
        self.poll_state();
        let mut presented = false;
        if self.retire_pending {
            let gate = self.form_gate(true);
            match self.committer.commit_retire(&mut self.view, gate) {
                CommitOutcome::Committed(presented_state) => {
                    self.retire_pending = false;
                    self.apply_presented(CommitOutcome::Committed(presented_state));
                    presented = true;
                }
                CommitOutcome::Busy => {}
                CommitOutcome::Deferred => {}
                CommitOutcome::Rejected(_) => {
                    self.view.set_unavailable();
                    self.retire_pending = false;
                    self.dirty = true;
                }
                CommitOutcome::Uncertain(_) => {
                    self.view.set_unavailable();
                    self.retire_pending = false;
                    self.dirty = false;
                }
            }
        }
        if self.dirty {
            let gate = self.form_gate(true);
            match self.committer.commit_redraw(&mut self.view, gate) {
                CommitOutcome::Committed(presented_state) => {
                    self.apply_presented(CommitOutcome::Committed(presented_state));
                    presented = true;
                }
                CommitOutcome::Busy => {}
                CommitOutcome::Deferred => {}
                CommitOutcome::Rejected(_) => {}
                CommitOutcome::Uncertain(_) => {
                    self.view.set_unavailable();
                    self.dirty = false;
                }
            }
        }
        self.committer.drive_domain_launch_readback();
        presented
    }

    fn poll_pending_auth(&mut self) {
        self.enforce_attempt_status();
        let Some(attempt) = self.attempt.as_ref() else {
            return;
        };
        if attempt.phase != AttemptPhase::Running {
            return;
        }
        if attempt.negative.is_some() {
            self.poll_terminal_negative();
            return;
        }
        if attempt.deferred_result.is_some() {
            self.poll_deferred_result();
        }
    }

    fn poll_terminal_negative(&mut self) {
        let Some(attempt) = self.attempt.as_ref() else {
            return;
        };
        if attempt.phase != AttemptPhase::Running {
            return;
        }
        let Some(binding) = attempt.binding else {
            return;
        };
        let Some(unavailable) = attempt.negative else {
            return;
        };
        let handle = attempt.handle;
        let publication = self.form_gate_except(Some(handle), false);
        match self.committer.commit_terminal_negative(
            &binding,
            unavailable,
            &mut self.view,
            publication,
            &self.authority,
        ) {
            CommitOutcome::Committed(()) => {
                self.authority.clear_disposal(handle);
                self.finish_settled_attempt(handle);
                self.attempt = None;
                if let Some(state) = self.committer.try_state() {
                    self.last_state = Some(state);
                    self.form_pending = (matches!(state, SeatState::Greeter | SeatState::Locked)
                        && (self.view.phase() == GreeterPhase::Unavailable
                            || self.view.challenge().is_none()))
                    .then_some(state);
                }
                self.dirty = true;
            }
            CommitOutcome::Busy | CommitOutcome::Deferred => {
                self.dirty = true;
            }
            CommitOutcome::Rejected(_) | CommitOutcome::Uncertain(_) => {
                self.authority.clear_disposal(handle);
                self.finish_settled_attempt(handle);
                self.attempt = None;
                self.view.set_unavailable();
                self.set_challenge(None);
                self.form_pending = self
                    .committer
                    .try_state()
                    .filter(|state| matches!(state, SeatState::Greeter | SeatState::Locked));
                self.dirty = false;
            }
        }
    }

    fn poll_deferred_result(&mut self) {
        let Some(attempt) = self.attempt.as_ref() else {
            return;
        };
        if attempt.phase != AttemptPhase::Running || attempt.deferred_result.is_none() {
            return;
        }
        let handle = attempt.handle;
        if self.committer.now() >= attempt.deadline {
            self.authority.revoke(handle, Disposition::Expired);
            self.invalidate_attempt(Vec::new(), AttemptView::Expire);
            return;
        }
        let Some(binding) = self.attempt.as_ref().and_then(|a| a.binding) else {
            self.invalidate_attempt(Vec::new(), AttemptView::Expire);
            return;
        };
        let mut decision = self
            .attempt
            .as_mut()
            .and_then(|attempt| attempt.deferred_result.take());
        if let Some(AuthResultOutcome::Success { identity, .. }) = decision.as_ref() {
            let needs_fact = self.attempt.as_ref().is_some_and(|attempt| {
                attempt.purpose == GreeterPurpose::Login && attempt.login_fact.is_none()
            });
            if needs_fact {
                if let Some(history) = self.account_history.clone() {
                    let verified = identity
                        .account_fact
                        .as_ref()
                        .and_then(|fact| history.verify_login_fact(fact));
                    if let Some(fact) = verified {
                        if let Some(attempt) = self.attempt.as_mut() {
                            attempt.login_fact = Some(fact);
                        }
                    }
                }
            }
        }
        let pam_service = self
            .attempt
            .as_ref()
            .expect("attempt")
            .config
            .pam_service
            .clone();
        let config_generation = self
            .attempt
            .as_ref()
            .expect("attempt")
            .config
            .generation
            .clone();
        let fixed_entry = self
            .attempt
            .as_ref()
            .expect("attempt")
            .config
            .fixed_entry
            .clone();
        let publication = self.form_gate(false);
        let outcome = self.committer.commit_auth_result(
            &binding,
            &mut decision,
            &mut self.view,
            publication,
            &self.authority,
        );
        match outcome {
            CommitOutcome::Committed(AuthOutcome::Expired { lease }) => {
                let mut leases = Vec::new();
                if let Some(lease) = lease {
                    leases.push(lease);
                }
                if let Some(lease) = decision.and_then(AuthResultOutcome::into_cleanup) {
                    leases.push(lease);
                }
                let view_action = match self.authority.disposition(handle) {
                    Some(Disposition::Cancelled) => AttemptView::Cancel,
                    Some(Disposition::Suppress) => AttemptView::Suppress,
                    Some(Disposition::Stale) => AttemptView::Stale,
                    Some(Disposition::Rejected) => AttemptView::Reject,
                    _ => AttemptView::Expire,
                };
                self.invalidate_attempt(leases, view_action);
            }
            CommitOutcome::Committed(AuthOutcome::Stale { lease }) => {
                let mut leases = Vec::new();
                if let Some(lease) = lease {
                    leases.push(lease);
                }
                if let Some(lease) = decision.and_then(AuthResultOutcome::into_cleanup) {
                    leases.push(lease);
                }
                self.authority.revoke(handle, Disposition::Suppress);
                self.invalidate_attempt(leases, AttemptView::Suppress);
            }
            CommitOutcome::Committed(AuthOutcome::Login {
                session_job,
                identity,
                cleanup,
            }) => {
                let login_fact = self
                    .attempt
                    .as_ref()
                    .and_then(|attempt| attempt.login_fact.clone());
                let success_seq = self
                    .attempt
                    .as_ref()
                    .and_then(|attempt| attempt.success_seq);
                if let (Some(seq), Some(fact)) = (success_seq, login_fact) {
                    self.pending_login_fact = Some(PendingLoginFact { seq, fact });
                }
                self.finish_settled_attempt(handle);
                self.attempt = None;
                self.pending_session = Some(PendingSession {
                    job_id: session_job.id,
                    cleanup,
                    deadline: session_job.deadline,
                    ready: None,
                });
                self.last_state = Some(SeatState::Preparing);
                self.dirty = true;
                let request = SessionLaunch {
                    identity,
                    seat_id: session_job.seat,
                    seat_generation: session_job.seat_generation,
                    login_instance: session_job.login_instance,
                    login_generation: session_job.login_generation,
                    domain: session_job.domain,
                    pam_service,
                    session_instance: session_job.login_instance,
                    session_control_socket: self.session_control_path.clone(),
                    config_generation,
                    fixed_entry,
                };
                if let Some(starter) = &self.starter {
                    let _ = starter.try_send(StartRequest::Session {
                        job_id: session_job.id,
                        request,
                    });
                }
            }
            CommitOutcome::Committed(AuthOutcome::Unlocked { cleanup }) => {
                self.handoff_cleanup(cleanup);
                self.finish_settled_attempt(handle);
                self.attempt = None;
                self.last_state = Some(SeatState::Preparing);
                self.dirty = true;
            }
            CommitOutcome::Committed(AuthOutcome::Failed { cleanup, .. }) => {
                self.handoff_cleanup(cleanup);
                self.finish_settled_attempt(handle);
                self.attempt = None;
                if let Some(state) = self.committer.try_state() {
                    self.last_state = Some(state);
                    if matches!(state, SeatState::Greeter | SeatState::Locked) {
                        if self.view.phase() == GreeterPhase::Unavailable {
                            self.form_pending = Some(state);
                        } else if matches!(
                            self.view.phase(),
                            GreeterPhase::Ready | GreeterPhase::Failed | GreeterPhase::Cancelled
                        ) {
                            self.form_pending = None;
                        }
                    } else {
                        self.form_pending = None;
                    }
                }
                self.dirty = true;
            }
            CommitOutcome::Busy | CommitOutcome::Deferred => {
                if let Some(attempt) = self.attempt.as_mut() {
                    attempt.deferred_result = decision;
                } else {
                    self.handoff_cleanup(decision.and_then(AuthResultOutcome::into_cleanup));
                }
                self.dirty = true;
            }
            CommitOutcome::Rejected(_) => {
                self.handoff_cleanup(decision.and_then(AuthResultOutcome::into_cleanup));
                self.finish_settled_attempt(handle);
                self.attempt = None;
                self.view.set_unavailable();
                self.set_challenge(None);
                self.form_pending = self
                    .committer
                    .try_state()
                    .filter(|state| matches!(state, SeatState::Greeter | SeatState::Locked));
                self.dirty = true;
            }
            CommitOutcome::Uncertain(_) => {
                self.handoff_cleanup(decision.and_then(AuthResultOutcome::into_cleanup));
                self.finish_settled_attempt(handle);
                self.attempt = None;
                self.view.set_unavailable();
                self.set_challenge(None);
                self.form_pending = self
                    .committer
                    .try_state()
                    .filter(|state| matches!(state, SeatState::Greeter | SeatState::Locked));
                self.dirty = false;
            }
        }
    }

    fn poll_input_probe(&mut self) {
        let Some(probe) = &self.input_probe else {
            return;
        };
        let available = probe();
        if available == self.input_available_now {
            return;
        }
        self.input_available_now = available;
        if !available {
            if self.attempt.is_some() {
                self.invalidate_attempt(Vec::new(), AttemptView::Expire);
            }
            let pending_session = self.pending_session.take();
            if let Some(pending) = pending_session {
                if self.committer.finish_pending_job(pending.job_id) {
                    if let Some(mut ready) = pending.ready {
                        ready.terminate();
                    }
                    self.handoff_cleanup(pending.cleanup);
                } else {
                    self.pending_session = Some(pending);
                }
            }
            self.set_challenge(None);
            self.view.set_unavailable();
            self.form_pending = None;
            if let Some(state) = self.committer.try_state() {
                self.last_state = Some(state);
            }
            self.dirty = true;
        } else if matches!(self.view.phase(), GreeterPhase::Unavailable) {
            // With trusted input proven again, the next poll presents a
            // fresh empty form; the previous attempt is never resumed.
            self.last_state = None;
            self.dirty = true;
        }
    }

    fn drain_starter_events(&mut self) {
        let mut events: Vec<StartEvent> = self.buffered_events.drain(..).collect();
        if let Some(starter) = &self.starter {
            loop {
                match starter.events().try_recv() {
                    Ok(event) => events.push(event),
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => break,
                }
            }
        }
        for event in events {
            self.apply_start_event(event);
        }
    }

    fn apply_start_event(&mut self, event: StartEvent) {
        match event {
            StartEvent::AuthStarted { .. } | StartEvent::SessionStarted { .. } => {}
            StartEvent::AuthStartFailed { job_id, handle } => {
                let matching = self.attempt.as_ref().is_some_and(|attempt| {
                    attempt.handle == handle && attempt.job_id() == Some(job_id)
                });
                if !matching {
                    return;
                }
                if let Some(attempt) = self.attempt.as_mut() {
                    attempt.worker_pending = false;
                    attempt.job_verified = true;
                }
                let phase = self.attempt.as_ref().expect("attempt").phase;
                if matches!(phase, AttemptPhase::Invalidated | AttemptPhase::Settling) {
                    self.drive_attempt_owner();
                    return;
                }
                self.enforce_attempt_status();
                let Some(attempt) = self.attempt.as_ref() else {
                    return;
                };
                if matches!(
                    attempt.phase,
                    AttemptPhase::Invalidated | AttemptPhase::Settling
                ) {
                    self.drive_attempt_owner();
                    return;
                }
                if self.committer.now() >= attempt.deadline || attempt.binding.is_some() {
                    self.authority.revoke(handle, Disposition::Expired);
                    self.invalidate_attempt(Vec::new(), AttemptView::Expire);
                } else {
                    self.authority.revoke(handle, Disposition::Rejected);
                    self.invalidate_attempt(Vec::new(), AttemptView::Reject);
                }
            }
            StartEvent::AuthResult {
                job_id,
                handle,
                outcome,
            } => {
                let matching = self.attempt.as_ref().is_some_and(|attempt| {
                    attempt.handle == handle && attempt.job_id() == Some(job_id)
                });
                if !matching {
                    self.handoff_cleanup(outcome.into_cleanup());
                    return;
                }
                let tracked = if let AuthResultOutcome::Success {
                    lease: Some(lease), ..
                } = &outcome
                {
                    self.authority
                        .track_resource(Some(handle), false, lease.observer());
                    true
                } else {
                    false
                };
                let _ = tracked;
                let phase = self.attempt.as_ref().expect("attempt").phase;
                if phase == AttemptPhase::Running {
                    let existing_disposition = self.authority.disposition(handle).or_else(|| {
                        self.committer
                            .now()
                            .ge(&self.authority.deadline(handle)?)
                            .then_some(Disposition::Expired)
                    });
                    if let Some(disposition) = existing_disposition {
                        if let Some(attempt) = self.attempt.as_mut() {
                            attempt.add_cleanup(outcome.into_cleanup());
                            attempt.worker_pending = false;
                            attempt.job_verified = true;
                        }
                        let view_action = match disposition {
                            Disposition::Cancelled => AttemptView::Cancel,
                            Disposition::Suppress => AttemptView::Suppress,
                            Disposition::Stale => AttemptView::Stale,
                            Disposition::Rejected => AttemptView::Reject,
                            _ => AttemptView::Expire,
                        };
                        self.authority.revoke(handle, disposition);
                        self.invalidate_attempt(Vec::new(), view_action);
                        return;
                    }
                    match outcome {
                        AuthResultOutcome::Denied | AuthResultOutcome::Unavailable(_) => {
                            let unavailable = matches!(outcome, AuthResultOutcome::Unavailable(_));
                            let disposition = if unavailable {
                                Disposition::Unavailable
                            } else {
                                Disposition::Denied
                            };
                            if !self.authority.result_current(handle, self.committer.now()) {
                                self.authority.revoke(handle, Disposition::Expired);
                                self.invalidate_attempt(Vec::new(), AttemptView::Expire);
                                return;
                            }
                            self.authority.revoke(handle, disposition);
                            if let Some(attempt) = self.attempt.as_mut() {
                                attempt.worker_pending = false;
                                attempt.job_verified = true;
                                attempt.negative = Some(unavailable);
                            }
                            // Withdraw the visible secret and challenge
                            // immediately without waiting for any lock.
                            self.view.set_account("");
                            self.set_challenge(None);
                            self.dirty = true;
                            self.poll_terminal_negative();
                        }
                        _ => {
                            let waiting = self
                                .attempt
                                .as_ref()
                                .is_some_and(|attempt| attempt.deferred_result.is_none());
                            if !waiting {
                                self.handoff_cleanup(outcome.into_cleanup());
                                return;
                            }
                            if let Some(attempt) = self.attempt.as_mut() {
                                attempt.deferred_result = Some(outcome);
                                attempt.worker_pending = false;
                                attempt.job_verified = true;
                            }
                            if self.committer.now()
                                >= self.attempt.as_ref().expect("attempt").deadline
                            {
                                self.authority.revoke(handle, Disposition::Expired);
                                self.invalidate_attempt(Vec::new(), AttemptView::Expire);
                            } else {
                                self.poll_deferred_result();
                            }
                        }
                    }
                } else {
                    if let Some(attempt) = self.attempt.as_mut() {
                        attempt.add_cleanup(outcome.into_cleanup());
                        attempt.worker_pending = false;
                        attempt.job_verified = true;
                    }
                    if phase == AttemptPhase::Verifying {
                        self.authority.revoke(handle, Disposition::Expired);
                        self.invalidate_attempt(Vec::new(), AttemptView::Expire);
                    } else {
                        self.drive_attempt_owner();
                    }
                }
            }
            StartEvent::SessionReady { job_id, session } => {
                let owns = self
                    .pending_session
                    .as_ref()
                    .is_some_and(|pending| pending.job_id == job_id);
                if !owns {
                    // A late result for an older job may only reclaim its own
                    // session; the replacement job's pending PAM, login and
                    // credentials stay untouched.
                    let mut session = session;
                    session.terminate();
                    return;
                }
                if let Some(pending) = self.pending_session.as_mut() {
                    if let Some(mut old) = pending.ready.take() {
                        old.terminate();
                    }
                    pending.ready = Some(session);
                }
                self.activate_pending_session();
            }
            StartEvent::SessionFailed { job_id, error } => {
                eprintln!("seatloomd: session launch failed: {error}");
                let owns = self
                    .pending_session
                    .as_ref()
                    .is_some_and(|pending| pending.job_id == job_id);
                let outcome = self.committer.commit_session_failed(job_id);
                match outcome {
                    CommitOutcome::Committed(()) => {
                        if owns {
                            if let Some(pending) = self.pending_session.take() {
                                if let Some(mut ready) = pending.ready {
                                    ready.terminate();
                                }
                                self.handoff_cleanup(pending.cleanup);
                            }
                            self.recover_session_failure_view();
                        }
                    }
                    CommitOutcome::Busy | CommitOutcome::Deferred => {
                        self.buffered_events
                            .push_back(StartEvent::SessionFailed { job_id, error });
                    }
                    CommitOutcome::Rejected(_) | CommitOutcome::Uncertain(_) => {
                        if owns {
                            if let Some(pending) = self.pending_session.take() {
                                if let Some(mut ready) = pending.ready {
                                    ready.terminate();
                                }
                                self.handoff_cleanup(pending.cleanup);
                            }
                            self.view.set_unavailable();
                            self.set_challenge(None);
                            self.form_pending = None;
                            self.dirty = true;
                        }
                    }
                }
            }
        }
    }

    /// A session that did not become active returns the Seat to the Greeter
    /// so the next login starts from a fully bound attempt.
    fn recover_session_failure_view(&mut self) {
        let Some(state) = self.committer.try_state() else {
            self.view.set_unavailable();
            self.set_challenge(None);
            self.last_state = None;
            self.form_pending = None;
            self.dirty = true;
            return;
        };
        let publication = self.form_gate(true);
        if publication.allow()
            && matches!(
                state,
                SeatState::Greeter | SeatState::Locked | SeatState::Paused
            )
        {
            let route = if matches!(state, SeatState::Greeter | SeatState::Locked) {
                self.committer.try_greeter_route()
            } else {
                Some((0, None))
            };
            if let Some((seat_generation, challenge)) = route {
                if self.view.reopen(None) {
                    self.view.complete_launch_failure();
                    self.view.set_greeter_challenge(
                        seat_generation,
                        challenge.map(|(id, generation)| GreeterChallenge { id, generation }),
                    );
                    self.form_pending = None;
                } else {
                    self.view.set_unavailable();
                    self.set_challenge(None);
                    self.form_pending = None;
                }
            } else {
                self.view.set_unavailable();
                self.set_challenge(None);
                self.last_state = None;
                self.form_pending = None;
                self.dirty = true;
                return;
            }
        } else {
            self.view.set_unavailable();
            self.set_challenge(None);
            self.form_pending =
                matches!(state, SeatState::Greeter | SeatState::Locked).then_some(state);
        }
        self.last_state = Some(state);
        self.dirty = true;
    }

    fn activate_pending_session(&mut self) {
        let Some(mut pending) = self.pending_session.take() else {
            return;
        };
        let Some(session) = pending.ready.take() else {
            self.pending_session = Some(pending);
            return;
        };
        let mut session = Some(session);
        let mut cleanup = pending.cleanup.take();
        match self.committer.commit_session_ready(
            pending.job_id,
            &mut session,
            &mut cleanup,
            &mut self.view,
        ) {
            CommitOutcome::Committed(SessionReadyOutcome::Active { retired }) => {
                if let Some(retired) = retired {
                    self.cleanup_retired(retired);
                }
                if let Some(state) = self.committer.try_state() {
                    self.last_state = Some(state);
                }
                self.dirty = true;
            }
            CommitOutcome::Committed(SessionReadyOutcome::Returned {
                session: mut ready,
                cleanup,
            }) => {
                ready.terminate();
                self.handoff_cleanup(cleanup);
                self.dirty = true;
            }
            CommitOutcome::Committed(SessionReadyOutcome::BindingFailed {
                session: mut ready,
                cleanup,
            }) => {
                ready.terminate();
                self.handoff_cleanup(cleanup);
                self.recover_session_failure_view();
                self.dirty = true;
            }
            CommitOutcome::Busy | CommitOutcome::Deferred => {
                pending.ready = session;
                pending.cleanup = cleanup;
                self.pending_session = Some(pending);
                self.dirty = true;
            }
            CommitOutcome::Rejected(_) | CommitOutcome::Uncertain(_) => {
                if let Some(mut ready) = session {
                    ready.terminate();
                }
                self.handoff_cleanup(cleanup);
                self.view.set_unavailable();
                self.set_challenge(None);
                self.form_pending = None;
                self.dirty = true;
            }
        }
    }

    fn poll_session(&mut self) {
        let Some(state) = self.committer.try_state() else {
            return;
        };
        if matches!(state, SeatState::Paused | SeatState::Quarantined) {
            return;
        }
        let retry_ready = self.pending_session.as_ref().is_some_and(|pending| {
            pending.ready.is_some() && self.committer.now() < pending.deadline
        });
        if retry_ready {
            self.activate_pending_session();
        }
        let expired_pending = self
            .pending_session
            .as_ref()
            .filter(|pending| self.committer.now() >= pending.deadline)
            .map(|pending| pending.job_id);
        if let Some(job_id) = expired_pending {
            match self.committer.commit_session_start_timeout(job_id) {
                CommitOutcome::Committed(()) => {
                    if let Some(pending) = self.pending_session.take() {
                        if let Some(mut ready) = pending.ready {
                            ready.terminate();
                        }
                        self.handoff_cleanup(pending.cleanup);
                    }
                    let Some(state) = self.committer.try_state() else {
                        self.view.set_unavailable();
                        self.set_challenge(None);
                        self.form_pending = None;
                        self.last_state = None;
                        self.dirty = true;
                        return;
                    };
                    let publication = self.form_gate(true);
                    if publication.allow()
                        && matches!(state, SeatState::Greeter | SeatState::Locked)
                    {
                        if let Some((seat_generation, challenge)) =
                            self.committer.try_greeter_route()
                        {
                            if self.view.reopen(None) {
                                if self.view.complete_launch_failure() {
                                    self.view.set_greeter_challenge(
                                        seat_generation,
                                        challenge.map(|(id, generation)| GreeterChallenge {
                                            id,
                                            generation,
                                        }),
                                    );
                                } else {
                                    self.view.set_unavailable();
                                    self.set_challenge(None);
                                }
                            } else {
                                self.view.set_unavailable();
                                self.set_challenge(None);
                            }
                        } else {
                            self.view.set_unavailable();
                            self.set_challenge(None);
                            self.last_state = None;
                            self.dirty = true;
                            return;
                        }
                    } else {
                        self.view.set_unavailable();
                        self.set_challenge(None);
                        if matches!(state, SeatState::Greeter | SeatState::Locked) {
                            self.form_pending = Some(state);
                        }
                    }
                    self.last_state = Some(state);
                    self.dirty = true;
                }
                CommitOutcome::Busy | CommitOutcome::Deferred => {
                    self.view.set_unavailable();
                    self.set_challenge(None);
                    self.form_pending = None;
                    self.dirty = true;
                }
                CommitOutcome::Rejected(_) | CommitOutcome::Uncertain(_) => {
                    if let Some(pending) = self.pending_session.take() {
                        if let Some(mut ready) = pending.ready {
                            ready.terminate();
                        }
                        self.handoff_cleanup(pending.cleanup);
                    }
                    self.view.set_unavailable();
                    self.set_challenge(None);
                    self.form_pending = None;
                    self.last_state = self.committer.try_state();
                    self.dirty = true;
                }
            }
            return;
        }
        let Some(wait) = self.committer.poll_active_session() else {
            return;
        };
        match wait.kind {
            ActiveKind::NoActive => {}
            ActiveKind::Exited => {
                let Some(binding) = wait.binding else {
                    return;
                };
                if matches!(
                    binding.gens.state,
                    SeatState::Desktop | SeatState::Locked | SeatState::Retiring
                ) {
                    let publication = self.form_gate(true);
                    let outcome = self.committer.commit_logout_observed(
                        &mut self.view,
                        Some(&binding),
                        publication,
                    );
                    self.apply_presented(outcome);
                } else {
                    let publication = self.form_gate(true);
                    let outcome = self.committer.commit_preparation_failed(
                        &binding,
                        &mut self.view,
                        publication,
                    );
                    match outcome {
                        CommitOutcome::Committed(retired) => {
                            if let Some(retired) = retired {
                                self.cleanup_retired(retired);
                            }
                            if let Some(state) = self.committer.try_state() {
                                self.last_state = Some(state);
                                if matches!(state, SeatState::Greeter | SeatState::Locked)
                                    && self.view.phase() == GreeterPhase::Unavailable
                                {
                                    self.form_pending = Some(state);
                                }
                            }
                        }
                        CommitOutcome::Busy | CommitOutcome::Deferred => {}
                        CommitOutcome::Rejected(_) | CommitOutcome::Uncertain(_) => {
                            self.view.set_unavailable();
                            self.set_challenge(None);
                            self.form_pending = None;
                            self.dirty = true;
                        }
                    }
                }
            }
            ActiveKind::Failed(_) | ActiveKind::Running => {
                // The commit re-reads the deadline and state under the Engine
                // lock, so a first frame that won the race defers it.
                let publication = self.form_gate(true);
                let outcome = self
                    .committer
                    .commit_preparation_timeout(&mut self.view, publication);
                match outcome {
                    CommitOutcome::Committed(retired) => {
                        if let Some(retired) = retired {
                            self.cleanup_retired(retired);
                        }
                        if let Some(state) = self.committer.try_state() {
                            self.last_state = Some(state);
                            if matches!(state, SeatState::Greeter | SeatState::Locked)
                                && self.view.phase() == GreeterPhase::Unavailable
                            {
                                self.form_pending = Some(state);
                            }
                        }
                    }
                    CommitOutcome::Busy | CommitOutcome::Deferred => {}
                    CommitOutcome::Rejected(_) | CommitOutcome::Uncertain(_) => {
                        self.view.set_unavailable();
                        self.set_challenge(None);
                        self.form_pending = None;
                        self.dirty = true;
                    }
                }
            }
        }
    }

    fn poll_state(&mut self) {
        let Some(state) = self.committer.try_state() else {
            return;
        };
        if matches!(state, SeatState::Paused | SeatState::Quarantined) {
            if self.abandon_pending_on_stop() {
                self.dirty = true;
            }
            self.last_state = Some(state);
            self.form_pending = None;
            return;
        }
        let invalidation_pending = self.attempt.as_ref().is_some_and(|attempt| {
            matches!(
                attempt.phase,
                AttemptPhase::Invalidated | AttemptPhase::Settling
            )
        });
        if state == SeatState::Greeter
            && self.last_state == Some(SeatState::Greeter)
            && !invalidation_pending
        {
            self.sync_greeter_projection();
        }
        if self.last_state != Some(state) && !invalidation_pending {
            match state {
                SeatState::Retiring => {
                    self.retire_pending = true;
                    self.dirty = true;
                    self.last_state = Some(state);
                }
                SeatState::Greeter | SeatState::Locked if !self.cleanup.is_healthy() => {
                    self.view.set_unavailable();
                    self.set_challenge(None);
                    self.form_pending = Some(state);
                    self.dirty = true;
                    self.last_state = Some(state);
                }
                SeatState::Desktop
                | SeatState::Greeter
                | SeatState::Locked
                | SeatState::Preparing
                | SeatState::Recovering => {
                    if state == SeatState::Greeter {
                        let arm = matches!(self.last_state, None | Some(SeatState::Desktop));
                        self.prepare_greeter_projection(arm);
                    }
                    let projection = self.pending_projection_payload();
                    let publication = self.form_gate(true);
                    let outcome = self.committer.commit_state_presentation_with_projection(
                        &mut self.view,
                        state,
                        publication,
                        projection,
                    );
                    match outcome {
                        CommitOutcome::Committed(_) => {
                            if state == SeatState::Greeter {
                                self.pending_projection = None;
                            }
                            self.apply_presented(outcome);
                        }
                        CommitOutcome::Busy | CommitOutcome::Deferred => {}
                        CommitOutcome::Rejected(_) | CommitOutcome::Uncertain(_) => {
                            self.apply_presented(outcome);
                        }
                    }
                }
                _ => {}
            }
        }
        if state == SeatState::Preparing
            && matches!(self.committer.try_has_active_producer(), Some(true))
            && matches!(
                self.committer
                    .try_has_trusted_kind(TrustedLayerKind::BlockingMessage),
                Some(true)
            )
        {
            match self.committer.commit_clear_blocking() {
                CommitOutcome::Committed(()) => self.dirty = true,
                CommitOutcome::Busy | CommitOutcome::Deferred => {}
                CommitOutcome::Rejected(_) | CommitOutcome::Uncertain(_) => {
                    self.view.set_unavailable();
                    self.set_challenge(None);
                    self.dirty = true;
                }
            }
        }
        match state {
            SeatState::Desktop => self.maybe_record_login_success(),
            SeatState::Greeter | SeatState::Locked => self.pending_login_fact = None,
            _ => {}
        }
    }

    fn prepare_greeter_projection(&mut self, arm: bool) {
        if self.pending_projection.is_some() {
            return;
        }
        let Some(history) = self.account_history.clone() else {
            return;
        };
        let Some((seat_generation, _)) = self.committer.try_greeter_route() else {
            return;
        };
        let view_generation = self.authority.view_generation();
        let snapshot = history.refresh_projection(seat_generation, view_generation);
        self.pending_projection = Some((snapshot, arm));
    }

    /// A trusted clear changes the projection generation while the Greeter is
    /// already presented. Apply the new projection and withdraw any submission
    /// started from the invalidated one.
    fn sync_greeter_projection(&mut self) {
        let Some(history) = self.account_history.clone() else {
            return;
        };
        if self.view.projection_generation() == history.projection_generation() {
            return;
        }
        if self.attempt.is_some() {
            self.invalidate_attempt(Vec::new(), AttemptView::Stale);
            return;
        }
        let Some(snapshot) = history.latest_projection() else {
            return;
        };
        self.view.set_account_projection(
            snapshot.candidates,
            snapshot.single_account_eligible,
            snapshot.generation,
        );
        self.dirty = true;
    }

    fn pending_projection_payload(&self) -> Option<(Vec<AccountCandidate>, bool, u64, bool)> {
        self.pending_projection.as_ref().map(|(snapshot, arm)| {
            (
                snapshot.candidates.clone(),
                snapshot.single_account_eligible,
                snapshot.generation,
                *arm,
            )
        })
    }

    fn maybe_record_login_success(&mut self) {
        let Some(pending) = self.pending_login_fact.clone() else {
            return;
        };
        let Some(history) = self.account_history.clone() else {
            self.pending_login_fact = None;
            return;
        };
        let ready = {
            let engine = self.committer.engine();
            let ready = match engine.try_lock() {
                Ok(engine) => {
                    engine.system().state() == SeatState::Desktop
                        && engine.system().lifecycle().first_frame_proven()
                        && self.live_input_available()
                }
                Err(_) => return,
            };
            ready
        };
        if !ready {
            return;
        }
        self.pending_login_fact = None;
        if history.record_login_success(
            pending.seq,
            &pending.fact.account_ref,
            &pending.fact.display_name,
        ) {
            if let Some((seat_generation, _)) = self.committer.try_greeter_route() {
                let view_generation = self.authority.view_generation();
                let _ = history.refresh_projection(seat_generation, view_generation);
            }
        }
    }

    /// Clear the transient attempt state when the Seat leaves the normal
    /// lifecycle for a paused or isolated state.
    fn abandon_pending_on_stop(&mut self) -> bool {
        self.pending_login_fact = None;
        let had_attempt = self.attempt.is_some();
        if had_attempt {
            self.invalidate_attempt(Vec::new(), AttemptView::Suppress);
        }
        let mut changed = had_attempt;
        if let Some(mut pending) = self.pending_session.take() {
            changed = true;
            if let Some(mut ready) = pending.ready.take() {
                ready.terminate();
            }
            if self.committer.finish_pending_job(pending.job_id) {
                self.handoff_cleanup(pending.cleanup);
                let publication = self.form_gate(true);
                let reopened = if publication.allow() && self.view.reopen(None) {
                    self.view.complete_launch_failure()
                } else {
                    false
                };
                if !reopened {
                    self.view.set_unavailable();
                    self.set_challenge(None);
                    self.form_pending = None;
                }
            } else {
                self.pending_session = Some(pending);
                self.view.set_unavailable();
                self.set_challenge(None);
                self.form_pending = None;
            }
            self.dirty = true;
        }
        if had_attempt {
            self.view.set_unavailable();
            self.set_challenge(None);
            self.form_pending = None;
        }
        changed
    }
}

impl Drop for DisplayManager {
    fn drop(&mut self) {
        self.authority.detach_owner(self.owner_token);
        if let Some(token) = self.consumer_token.take() {
            self.commands.revoke_consumer(token);
        }
        if let Some(active) = self.committer.take_active() {
            self.cleanup_retired(Retired {
                session: Some(active.session),
                cleanup: active.cleanup,
            });
        }
        if let Some(pending) = self.pending_session.take() {
            if let Some(mut ready) = pending.ready {
                ready.terminate();
            }
            self.handoff_cleanup(pending.cleanup);
        }
        if let Some(mut attempt) = self.attempt.take() {
            if let Some(mut result) = attempt.deferred_result.take() {
                attempt.add_cleanup(result.take_cleanup());
            }
            self.handoff_resources(attempt.cleanup);
        }
        self.drive_deferred_cleanup();
    }
}

fn key_character(code: u32, shift: bool) -> Option<char> {
    let value = match code {
        2 => '1',
        3 => '2',
        4 => '3',
        5 => '4',
        6 => '5',
        7 => '6',
        8 => '7',
        9 => '8',
        10 => '9',
        11 => '0',
        12 => '-',
        13 => '=',
        16 => 'q',
        17 => 'w',
        18 => 'e',
        19 => 'r',
        20 => 't',
        21 => 'y',
        22 => 'u',
        23 => 'i',
        24 => 'o',
        25 => 'p',
        26 => '[',
        27 => ']',
        30 => 'a',
        31 => 's',
        32 => 'd',
        33 => 'f',
        34 => 'g',
        35 => 'h',
        36 => 'j',
        37 => 'k',
        38 => 'l',
        39 => ';',
        40 => '\'',
        41 => '`',
        43 => '\\',
        44 => 'z',
        45 => 'x',
        46 => 'c',
        47 => 'v',
        48 => 'b',
        49 => 'n',
        50 => 'm',
        51 => ',',
        52 => '.',
        53 => '/',
        57 => ' ',
        _ => return None,
    };
    if shift {
        Some(match value {
            '1' => '!',
            '2' => '@',
            '3' => '#',
            '4' => '$',
            '5' => '%',
            '6' => '^',
            '7' => '&',
            '8' => '*',
            '9' => '(',
            '0' => ')',
            '-' => '_',
            '=' => '+',
            '[' => '{',
            ']' => '}',
            ';' => ':',
            '\'' => '"',
            '`' => '~',
            '\\' => '|',
            ',' => '<',
            '.' => '>',
            '/' => '?',
            other => other.to_ascii_uppercase(),
        })
    } else {
        Some(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::fd::BorrowedFd;
    use std::os::unix::process::ExitStatusExt;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc::{channel, Receiver, Sender};
    use std::sync::Condvar;
    use std::thread;

    use seatloom_core::credential::CredentialSigner;
    use seatloom_core::greeter::{AccountCandidate, AvatarState, GreeterFocus, GreeterStep};
    use seatloom_core::{
        AuthDecision, AuthRequest, AuthStage, BackendDecision, BackendFrame, Clock, DeviceEvent,
        EngineConfig, HeadlessBackend, Inbound, InputKind, ManualClock, OutputConfig, PeerIdentity,
        PendingAuthentication, PendingSession, PresentationBackend, RouteFacts,
        ScanoutStopEvidence, SeatConfig, SessionError, StaticProcessVerifier, SystemLayer,
    };
    use seatloom_protocol::{ActivateProducer, Hello, Message, SubmitBuffer, VersionRange};

    use crate::account_history::{ClearHistoryRequest, ClearHistoryResult};
    use crate::cleanup::{CleanupExecutor, CleanupResource};
    use crate::effect::{
        ActiveKind, ActiveWait, AuthorityKind, BeginAuthOutcome, SeatBinding, SeatEffectCommitter,
        SessionJob, SubmitAuthBinding,
    };
    use seatloom_core::greeter::GreeterNotice;
    use seatloom_core::render::OwnedSurface;
    use seatloom_core::GreeterView;

    type RecordedSystemFrames = Arc<Mutex<Vec<(u64, u32, Vec<SystemLayer>)>>>;

    /// Test-only frame classifier and gate. It lets a test distinguish the
    /// closed safe surface from the clean pending-resume target by rendered
    /// pixels and reject or isolate target frames deterministically, without
    /// sleeping or relying on thread scheduling.
    #[derive(Default)]
    struct BackendScript {
        safe_pixels: Mutex<Option<OwnedSurface>>,
        target_pixels: Mutex<Option<OwnedSurface>>,
        reject_safe: AtomicBool,
        reject_target: AtomicBool,
        uncertain_target: AtomicBool,
        safe_received: AtomicUsize,
        safe_rejected: AtomicUsize,
        target_received: AtomicUsize,
        target_rejected: AtomicUsize,
        enables: AtomicUsize,
    }

    impl BackendScript {
        fn arm(&self, safe: OwnedSurface, target: OwnedSurface) {
            *self.safe_pixels.lock().expect("safe_pixels") = Some(safe);
            *self.target_pixels.lock().expect("target_pixels") = Some(target);
        }

        fn is_safe(&self, pixels: &OwnedSurface) -> bool {
            self.safe_pixels.lock().expect("safe_pixels").as_ref() == Some(pixels)
        }

        fn is_target(&self, pixels: &OwnedSurface) -> bool {
            self.target_pixels.lock().expect("target_pixels").as_ref() == Some(pixels)
        }
    }

    struct RecordingBackend {
        inner: HeadlessBackend,
        disabled: Arc<AtomicBool>,
        submissions: Arc<AtomicUsize>,
        reject_next: Arc<AtomicUsize>,
        recorded_system: RecordedSystemFrames,
        script: Arc<BackendScript>,
    }

    impl PresentationBackend for RecordingBackend {
        fn submit(&mut self, frame: &BackendFrame, storage: &[BorrowedFd<'_>]) -> BackendDecision {
            self.submissions.fetch_add(1, Ordering::SeqCst);
            self.inner.submit(frame, storage)
        }

        fn submit_system(
            &mut self,
            output_id: u64,
            output_generation: u32,
            layers: &[SystemLayer],
        ) -> BackendDecision {
            self.submissions.fetch_add(1, Ordering::SeqCst);
            self.recorded_system.lock().expect("recorded_system").push((
                output_id,
                output_generation,
                layers.to_vec(),
            ));
            if self.disabled.load(Ordering::SeqCst) {
                return BackendDecision::Uncertain(seatloom_protocol::Reason::Unavailable);
            }
            if let Some(greeter) = layers
                .iter()
                .find(|layer| layer.descriptor.kind == TrustedLayerKind::Greeter)
            {
                if self.script.is_safe(&greeter.pixels) {
                    self.script.safe_received.fetch_add(1, Ordering::SeqCst);
                    if self.script.reject_safe.load(Ordering::SeqCst) {
                        self.script.safe_rejected.fetch_add(1, Ordering::SeqCst);
                        return BackendDecision::Rejected(seatloom_protocol::Reason::Unsupported);
                    }
                } else if self.script.is_target(&greeter.pixels) {
                    self.script.target_received.fetch_add(1, Ordering::SeqCst);
                    if self.script.uncertain_target.swap(false, Ordering::SeqCst) {
                        return BackendDecision::Uncertain(seatloom_protocol::Reason::Unavailable);
                    }
                    if self.script.reject_target.load(Ordering::SeqCst) {
                        self.script.target_rejected.fetch_add(1, Ordering::SeqCst);
                        return BackendDecision::Rejected(seatloom_protocol::Reason::Unsupported);
                    }
                }
            }
            if self.reject_next.load(Ordering::SeqCst) > 0 {
                self.reject_next.fetch_sub(1, Ordering::SeqCst);
                return BackendDecision::Rejected(seatloom_protocol::Reason::Unsupported);
            }
            self.inner
                .submit_system(output_id, output_generation, layers)
        }

        fn stop_scanout(
            &mut self,
            output_id: u64,
            output_generation: u32,
        ) -> Result<ScanoutStopEvidence, seatloom_core::BackendError> {
            Ok(ScanoutStopEvidence {
                output_id,
                output_generation,
                crtc_id: 1,
                crtc_active: false,
                planes: Vec::new(),
                observed_at_ns: 1,
            })
        }

        fn set_session_enabled(
            &mut self,
            enabled: bool,
        ) -> Result<(), seatloom_core::BackendError> {
            self.script.enables.fetch_add(1, Ordering::SeqCst);
            self.inner.set_session_enabled(enabled)
        }
    }

    struct FakePendingAuth {
        owner: Arc<FakeAuth>,
        decision: AuthDecision,
    }

    impl PendingAuthentication for FakePendingAuth {
        fn finish(
            self: Box<Self>,
            permit: &mut dyn seatloom_core::auth::AuthPermit,
        ) -> AuthDecision {
            if let Some(receiver) = self.owner.finish_gate.lock().expect("gate").take() {
                self.owner.finish_entered.fetch_add(1, Ordering::SeqCst);
                let _ = receiver.recv();
            }
            if !self.owner.delay.is_zero() {
                thread::sleep(self.owner.delay);
            }
            if !matches!(&self.decision, AuthDecision::Success { .. }) {
                return self.decision;
            }
            let owner = self.owner.clone();
            let mut credentials = || {
                owner.credential_effects.fetch_add(1, Ordering::SeqCst);
                if let Some(receiver) = owner.credential_gate.lock().expect("gate").take() {
                    owner.credential_entered.fetch_add(1, Ordering::SeqCst);
                    let _ = receiver.recv();
                }
                0
            };
            if permit
                .permit(AuthStage::Credentials, &mut credentials)
                .is_none()
            {
                return AuthDecision::Unavailable("attempt is no longer current".to_string());
            }
            if let Some(receiver) = owner.between_creds.lock().expect("gate").take() {
                owner.between_entered.fetch_add(1, Ordering::SeqCst);
                let _ = receiver.recv();
            }
            let mut opened = || {
                owner.session_effects.fetch_add(1, Ordering::SeqCst);
                0
            };
            if permit.permit(AuthStage::Session, &mut opened).is_none() {
                return AuthDecision::Unavailable("attempt is no longer current".to_string());
            }
            self.decision
        }
    }

    struct FakeAuth {
        decisions: Mutex<VecDeque<AuthDecision>>,
        seen: Mutex<Vec<String>>,
        seen_secret_lens: Arc<Mutex<Vec<usize>>>,
        seen_pam: Mutex<Vec<String>>,
        delay: Duration,
        starts: Arc<AtomicUsize>,
        finish_gate: Mutex<Option<Receiver<()>>>,
        finish_entered: Arc<AtomicUsize>,
        credential_gate: Mutex<Option<Receiver<()>>>,
        credential_entered: Arc<AtomicUsize>,
        credential_effects: Arc<AtomicUsize>,
        session_effects: Arc<AtomicUsize>,
        between_creds: Mutex<Option<Receiver<()>>>,
        between_entered: Arc<AtomicUsize>,
    }

    impl FakeAuth {
        fn new(decisions: Vec<AuthDecision>) -> Arc<Self> {
            Arc::new(FakeAuth {
                decisions: Mutex::new(decisions.into()),
                seen: Mutex::new(Vec::new()),
                seen_secret_lens: Arc::new(Mutex::new(Vec::new())),
                seen_pam: Mutex::new(Vec::new()),
                delay: Duration::ZERO,
                starts: Arc::new(AtomicUsize::new(0)),
                finish_gate: Mutex::new(None),
                finish_entered: Arc::new(AtomicUsize::new(0)),
                credential_gate: Mutex::new(None),
                credential_entered: Arc::new(AtomicUsize::new(0)),
                credential_effects: Arc::new(AtomicUsize::new(0)),
                session_effects: Arc::new(AtomicUsize::new(0)),
                between_creds: Mutex::new(None),
                between_entered: Arc::new(AtomicUsize::new(0)),
            })
        }

        fn block_finish(&self) -> std::sync::mpsc::Sender<()> {
            let (sender, receiver) = channel();
            *self.finish_gate.lock().expect("gate") = Some(receiver);
            sender
        }

        fn block_credentials(&self) -> std::sync::mpsc::Sender<()> {
            let (sender, receiver) = channel();
            *self.credential_gate.lock().expect("gate") = Some(receiver);
            sender
        }

        fn block_between_segments(&self) -> std::sync::mpsc::Sender<()> {
            let (sender, receiver) = channel();
            *self.between_creds.lock().expect("gate") = Some(receiver);
            sender
        }
    }

    impl Authenticator for FakeAuth {
        fn start(&self, request: AuthRequest) -> Result<Box<dyn PendingAuthentication>, String> {
            self.seen
                .lock()
                .expect("seen")
                .push(request.account.clone());
            self.seen_secret_lens
                .lock()
                .expect("seen secret lengths")
                .push(request.secret.len());
            self.seen_pam
                .lock()
                .expect("seen pam")
                .push(request.pam_service.clone());
            self.starts.fetch_add(1, Ordering::SeqCst);
            let decision = self
                .decisions
                .lock()
                .expect("decisions")
                .pop_front()
                .unwrap_or(AuthDecision::Denied);
            Ok(Box::new(FakePendingAuth {
                owner: Arc::new(FakeAuth {
                    decisions: Mutex::new(VecDeque::new()),
                    seen: Mutex::new(Vec::new()),
                    seen_secret_lens: self.seen_secret_lens.clone(),
                    seen_pam: Mutex::new(Vec::new()),
                    delay: self.delay,
                    starts: Arc::new(AtomicUsize::new(0)),
                    finish_gate: Mutex::new(self.finish_gate.lock().expect("gate").take()),
                    finish_entered: self.finish_entered.clone(),
                    credential_gate: Mutex::new(self.credential_gate.lock().expect("gate").take()),
                    credential_entered: self.credential_entered.clone(),
                    credential_effects: self.credential_effects.clone(),
                    session_effects: self.session_effects.clone(),
                    between_creds: Mutex::new(self.between_creds.lock().expect("gate").take()),
                    between_entered: self.between_entered.clone(),
                }),
                decision,
            }))
        }
    }

    struct FakeSession {
        pid: u32,
        exited: Arc<AtomicBool>,
        terminated: Arc<AtomicBool>,
    }

    impl seatloom_core::LoginSession for FakeSession {
        fn pid(&self) -> u32 {
            self.pid
        }

        fn try_wait(&mut self) -> Result<Option<std::process::ExitStatus>, SessionError> {
            if self.exited.load(Ordering::SeqCst) {
                return Ok(Some(std::process::ExitStatus::from_raw(1 << 8)));
            }
            Ok(None)
        }

        fn terminate(&mut self) {
            self.terminated.store(true, Ordering::SeqCst);
        }
    }

    struct FakePendingSession {
        owner: Arc<FakeLauncher>,
        request: SessionLaunch,
    }

    impl PendingSession for FakePendingSession {
        fn pid(&self) -> u32 {
            42
        }

        fn finish(
            self: Box<Self>,
            credential: &mut dyn FnMut(u32, u64) -> Result<Vec<u8>, String>,
        ) -> Result<Box<dyn seatloom_core::LoginSession>, SessionError> {
            self.owner.finishes.fetch_add(1, Ordering::SeqCst);
            if let Some(receiver) = self.owner.finish_gate.lock().expect("gate").take() {
                self.owner.finish_entered.fetch_add(1, Ordering::SeqCst);
                let _ = receiver.recv();
            }
            if self.owner.fail.load(Ordering::SeqCst) {
                self.owner.terminated.store(true, Ordering::SeqCst);
                return Err(SessionError::Unavailable(
                    "injected launch failure".to_string(),
                ));
            }
            if let Some(hook) = self
                .owner
                .before_credential
                .lock()
                .expect("before_credential")
                .clone()
            {
                hook();
            }
            let delay = *self.owner.delay.lock().expect("delay");
            if !delay.is_zero() {
                thread::sleep(delay);
            }
            let credential = match credential(42, 7) {
                Ok(credential) => credential,
                Err(error) => {
                    self.owner.terminated.store(true, Ordering::SeqCst);
                    return Err(SessionError::Unavailable(error));
                }
            };
            assert!(!credential.is_empty());
            self.owner
                .launches
                .lock()
                .expect("launches")
                .push(self.request);
            Ok(Box::new(FakeSession {
                pid: 42,
                exited: self.owner.exits.clone(),
                terminated: self.owner.terminated.clone(),
            }))
        }

        fn terminate(&mut self) {
            self.owner.terminated.store(true, Ordering::SeqCst);
        }
    }

    struct FakeLauncher {
        exits: Arc<AtomicBool>,
        terminated: Arc<AtomicBool>,
        launches: Arc<Mutex<Vec<SessionLaunch>>>,
        spawns: Arc<AtomicUsize>,
        finishes: Arc<AtomicUsize>,
        fail: Arc<AtomicBool>,
        delay: Mutex<Duration>,
        before_credential: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
        finish_gate: Mutex<Option<Receiver<()>>>,
        finish_entered: Arc<AtomicUsize>,
    }

    impl FakeLauncher {
        fn new() -> Arc<Self> {
            Arc::new(FakeLauncher {
                exits: Arc::new(AtomicBool::new(false)),
                terminated: Arc::new(AtomicBool::new(false)),
                launches: Arc::new(Mutex::new(Vec::new())),
                spawns: Arc::new(AtomicUsize::new(0)),
                finishes: Arc::new(AtomicUsize::new(0)),
                fail: Arc::new(AtomicBool::new(false)),
                delay: Mutex::new(Duration::ZERO),
                before_credential: Mutex::new(None),
                finish_gate: Mutex::new(None),
                finish_entered: Arc::new(AtomicUsize::new(0)),
            })
        }
    }

    impl SessionLauncher for FakeLauncher {
        fn spawn(&self, request: &SessionLaunch) -> Result<Box<dyn PendingSession>, SessionError> {
            self.spawns.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(FakePendingSession {
                owner: Arc::new(FakeLauncher {
                    exits: self.exits.clone(),
                    terminated: self.terminated.clone(),
                    launches: self.launches.clone(),
                    spawns: self.spawns.clone(),
                    finishes: self.finishes.clone(),
                    fail: self.fail.clone(),
                    delay: Mutex::new(*self.delay.lock().expect("delay")),
                    before_credential: Mutex::new(
                        self.before_credential.lock().expect("hook").clone(),
                    ),
                    finish_gate: Mutex::new(self.finish_gate.lock().expect("gate").take()),
                    finish_entered: self.finish_entered.clone(),
                }),
                request: request.clone(),
            }))
        }
    }

    fn activate_existing_producer(
        engine: &Arc<Mutex<Engine>>,
        login_instance: u64,
        domain: u64,
    ) -> (u64, u64) {
        let credential = engine
            .lock()
            .expect("engine")
            .issue_credential(seatloom_core::IssueRequest {
                login_instance,
                login_generation: 1,
                process_pid: 42,
                process_start_time: 7,
                role: 1,
                purpose: 1,
                domain,
                seat: 1,
            })
            .expect("credential");
        let conn = engine
            .lock()
            .expect("engine")
            .open_connection(PeerIdentity {
                pid: 42,
                uid: 1000,
                gid: 1000,
                start_time: Some(7),
            });
        let hello = Message::Hello(Hello {
            versions: vec![VersionRange {
                major: 1,
                minor_min: 0,
                minor_max: 2,
            }],
            required: vec!["buffer.v1".to_string()],
            optional: Vec::new(),
        });
        let welcome = engine.lock().expect("engine").handle(
            conn,
            Inbound {
                message: hello,
                request_id: 1,
                generation: 0,
                fds: Vec::new(),
            },
        );
        assert!(matches!(welcome.out[0].message, Message::Welcome(_)));
        let activated = engine.lock().expect("engine").handle(
            conn,
            Inbound {
                message: Message::ActivateProducer(ActivateProducer { credential }),
                request_id: 2,
                generation: 0,
                fds: Vec::new(),
            },
        );
        assert!(!activated.close, "producer must activate");
        match activated.out.into_iter().next().map(|wire| wire.message) {
            Some(Message::ProducerActive(active)) => (conn, active.producer_id),
            other => panic!("expected producer active, got {other:?}"),
        }
    }

    fn identity(account: &str) -> seatloom_core::UserIdentity {
        seatloom_core::UserIdentity {
            name: account.to_string(),
            uid: 1000,
            gid: 1000,
            home: PathBuf::from("/home/tester"),
            shell: PathBuf::from("/bin/sh"),
            pam_env: Vec::new(),
            account_fact: None,
        }
    }

    struct CleanupTestState {
        staged: VecDeque<Box<dyn CleanupResource>>,
        healthy: bool,
    }

    struct TestCleanupExecutor {
        state: Arc<Mutex<CleanupTestState>>,
    }

    impl TestCleanupExecutor {
        fn new() -> Arc<Self> {
            Self::with_health(true)
        }

        fn unhealthy() -> Arc<Self> {
            Self::with_health(false)
        }

        fn with_health(healthy: bool) -> Arc<Self> {
            Arc::new(Self {
                state: Arc::new(Mutex::new(CleanupTestState {
                    staged: VecDeque::new(),
                    healthy,
                })),
            })
        }

        fn stage(&self, resource: Box<dyn CleanupResource>) {
            self.state
                .lock()
                .expect("cleanup state")
                .staged
                .push_back(resource);
        }
    }

    impl CleanupExecutor for TestCleanupExecutor {
        fn is_healthy(&self) -> bool {
            self.state.lock().expect("cleanup state").healthy
        }

        fn adopt_session(
            &self,
            session: Option<seatloom_core::PamSession>,
        ) -> Option<Box<dyn CleanupResource>> {
            let mut state = self.state.lock().expect("cleanup state");
            if let Some(resource) = state.staged.pop_front() {
                return Some(resource);
            }
            drop(state);
            crate::cleanup::default_cleanup_executor().adopt_session(session)
        }
    }

    struct BlockingCleanupResource {
        closes: Arc<AtomicUsize>,
        timed_out: Arc<AtomicBool>,
        on_auth_worker: Option<Arc<AtomicBool>>,
        entered: Option<Sender<()>>,
        finished: Option<Sender<()>>,
        gate: Arc<(Mutex<bool>, Condvar)>,
    }

    impl CleanupResource for BlockingCleanupResource {
        fn close(self: Box<Self>) {
            if let Some(on_auth_worker) = &self.on_auth_worker {
                on_auth_worker.store(
                    thread::current().name() == Some("seatloom-auth-worker"),
                    Ordering::SeqCst,
                );
            }
            self.closes.fetch_add(1, Ordering::SeqCst);
            if let Some(entered) = &self.entered {
                let _ = entered.send(());
            }
            let (lock, cv) = &*self.gate;
            let guard = lock.lock().expect("blocking close gate");
            let (guard, _) = cv
                .wait_timeout_while(guard, Duration::from_secs(3), |open| !*open)
                .expect("blocking close wait");
            if !*guard {
                self.timed_out.store(true, Ordering::SeqCst);
            }
            if let Some(finished) = &self.finished {
                let _ = finished.send(());
            }
        }
    }

    type CloseGate = Arc<(Mutex<bool>, Condvar)>;

    fn blocking_cleanup_resource(
        closes: Arc<AtomicUsize>,
        timed_out: Arc<AtomicBool>,
        entered: Option<Sender<()>>,
        on_auth_worker: Option<Arc<AtomicBool>>,
    ) -> (Box<dyn CleanupResource>, CloseGate) {
        blocking_cleanup_resource_with_completion(closes, timed_out, entered, None, on_auth_worker)
    }

    fn blocking_cleanup_resource_with_completion(
        closes: Arc<AtomicUsize>,
        timed_out: Arc<AtomicBool>,
        entered: Option<Sender<()>>,
        finished: Option<Sender<()>>,
        on_auth_worker: Option<Arc<AtomicBool>>,
    ) -> (Box<dyn CleanupResource>, CloseGate) {
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        (
            Box::new(BlockingCleanupResource {
                closes,
                timed_out,
                on_auth_worker,
                entered,
                finished,
                gate: gate.clone(),
            }),
            gate,
        )
    }

    struct Fixture {
        engine: Arc<Mutex<Engine>>,
        auth: Arc<FakeAuth>,
        launcher: Arc<FakeLauncher>,
        cleanup: Arc<TestCleanupExecutor>,
        commands: DisplayCommandQueue,
        trusted: TrustedInputQueue,
        authority: Arc<RevocationAuthority>,
        config: DisplayManagerConfig,
        with_launcher: bool,
        backend_disabled: Arc<AtomicBool>,
        submissions: Arc<AtomicUsize>,
        reject_next: Arc<AtomicUsize>,
        recorded_system: RecordedSystemFrames,
        script: Arc<BackendScript>,
        manager: DisplayManager,
        clock: Arc<ManualClock>,
        clock_base: Instant,
    }

    impl Fixture {
        fn new(auth: Arc<FakeAuth>) -> Self {
            Self::with(auth, true)
        }

        fn without_launcher(auth: Arc<FakeAuth>) -> Self {
            Self::with(auth, false)
        }

        fn with(auth: Arc<FakeAuth>, with_launcher: bool) -> Self {
            Self::with_cleanup(auth, with_launcher, TestCleanupExecutor::new())
        }

        fn with_cleanup(
            auth: Arc<FakeAuth>,
            with_launcher: bool,
            cleanup: Arc<TestCleanupExecutor>,
        ) -> Self {
            let verifier = Arc::new(StaticProcessVerifier::new());
            verifier.add(42, 7, 1000);
            let backend_disabled = Arc::new(AtomicBool::new(false));
            let submissions = Arc::new(AtomicUsize::new(0));
            let reject_next = Arc::new(AtomicUsize::new(0));
            let recorded_system = Arc::new(Mutex::new(Vec::new()));
            let script = Arc::new(BackendScript::default());
            let clock = Arc::new(ManualClock::new(1));
            let clock_base = Instant::now();
            let backend = RecordingBackend {
                inner: HeadlessBackend::new(Arc::new(ManualClock::new(1))),
                disabled: backend_disabled.clone(),
                submissions: submissions.clone(),
                reject_next: reject_next.clone(),
                recorded_system: recorded_system.clone(),
                script: script.clone(),
            };
            let engine = Engine::new(
                EngineConfig::new(SeatConfig {
                    seat_id: 1,
                    outputs: vec![OutputConfig::standard("primary", 640, 480)],
                }),
                clock.clone(),
                verifier,
                CredentialSigner::new([1; 32], 1),
                Box::new(backend),
            )
            .expect("engine");
            let engine = Arc::new(Mutex::new(engine));
            let launcher = FakeLauncher::new();
            let trusted: TrustedInputQueue = Arc::new(Mutex::new(Vec::new()));
            let commands = DisplayCommandQueue::new();
            let authority = RevocationAuthority::for_seat(1);
            let config = DisplayManagerConfig {
                host_label: "testhost".to_string(),
                seat_name: "seat0".to_string(),
                pam_service: "seatloom".to_string(),
                session_command: Some(PathBuf::from("/usr/libexec/seatloom-session")),
                session_args: Vec::new(),
                input_available: true,
                rescue_available: false,
                osk_available: false,
                preparation_timeout: Duration::from_secs(5),
                auth_timeout: Duration::from_secs(5),
                login_accept_timeout: Duration::from_secs(5),
                config_generation: "deployment".to_string(),
            };
            let manager = DisplayManager::with_cleanup(
                engine.clone(),
                vec![DisplayOutput {
                    output_id: 1,
                    width: 640,
                    height: 480,
                }],
                config.clone(),
                DisplayManagerDeps {
                    auth: Some(auth.clone() as Arc<dyn Authenticator>),
                    launcher: with_launcher.then(|| launcher.clone() as Arc<dyn SessionLauncher>),
                    trusted: trusted.clone(),
                    commands: Some(commands.clone()),
                    cleanup: cleanup.clone(),
                    authority: authority.clone(),
                },
            );
            Fixture {
                engine,
                auth,
                launcher,
                cleanup,
                commands,
                trusted,
                authority,
                config,
                with_launcher,
                backend_disabled,
                submissions,
                reject_next,
                recorded_system,
                script,
                manager,
                clock,
                clock_base,
            }
        }

        fn set_backend_disabled(&self, disabled: bool) {
            self.backend_disabled.store(disabled, Ordering::SeqCst);
        }

        fn reject_next_submission(&self) {
            self.reject_next.fetch_add(1, Ordering::SeqCst);
        }

        fn submissions(&self) -> usize {
            self.submissions.load(Ordering::SeqCst)
        }

        fn type_text(&mut self, text: &str) {
            for character in text.chars() {
                let Some(code) = code_for(character) else {
                    continue;
                };
                self.press(code);
            }
        }

        fn press(&mut self, code: u32) {
            let challenge = self.manager.view().challenge();
            let (challenge_id, challenge_generation) = challenge
                .map(|challenge| (challenge.id, challenge.generation))
                .unwrap_or((0, 0));
            for pressed in [true, false] {
                self.manager.handle_event(&TrustedInputEvent {
                    challenge_id,
                    challenge_generation,
                    device_id: 1,
                    kind: "key".to_string(),
                    code,
                    pressed,
                    x: 0,
                    y: 0,
                    contact_id: 0,
                    phase: "none".to_string(),
                });
            }
        }

        fn press_tagged(&mut self, challenge: GreeterChallenge, code: u32) {
            for pressed in [true, false] {
                self.manager.handle_event(&TrustedInputEvent {
                    challenge_id: challenge.id,
                    challenge_generation: challenge.generation,
                    device_id: 1,
                    kind: "key".to_string(),
                    code,
                    pressed,
                    x: 0,
                    y: 0,
                    contact_id: 0,
                    phase: "none".to_string(),
                });
            }
        }

        fn type_text_tagged(&mut self, challenge: GreeterChallenge, text: &str) {
            for character in text.chars() {
                let Some(code) = code_for(character) else {
                    continue;
                };
                self.press_tagged(challenge, code);
            }
        }

        fn queue_key(&self, challenge: GreeterChallenge, code: u32) {
            for pressed in [true, false] {
                self.trusted
                    .lock()
                    .expect("trusted")
                    .push(TrustedInputEvent {
                        challenge_id: challenge.id,
                        challenge_generation: challenge.generation,
                        device_id: 1,
                        kind: "key".to_string(),
                        code,
                        pressed,
                        x: 0,
                        y: 0,
                        contact_id: 0,
                        phase: "none".to_string(),
                    });
            }
        }

        fn queue_text(&self, challenge: GreeterChallenge, text: &str) {
            for character in text.chars() {
                if let Some(code) = code_for(character) {
                    self.queue_key(challenge, code);
                }
            }
        }

        fn script(&self) -> &BackendScript {
            &self.script
        }

        fn pause(&mut self) {
            self.engine.lock().expect("engine").system_mut().suspend();
            self.manager.poll();
        }

        fn formal_pause(&mut self) -> PauseReport {
            let (ack_tx, ack_rx) = channel();
            assert!(self.commands.enqueue(DisplayCommand::PlatformPause {
                device_generation: 1,
                deadline: Instant::now() + Duration::from_millis(500),
                ack: ack_tx,
            }));
            self.manager.poll();
            let report = ack_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("cooperative pause report");
            assert!(report.proven, "formal cooperative pause must be proven");
            assert!(
                self.manager.gate().effect_latch_sealed(),
                "formal cooperative pause must seal the temporary effect latch"
            );
            report
        }

        fn queue_lock(&self) {
            assert!(self.commands.enqueue(DisplayCommand::Lock));
        }

        fn queue_logout(&self) {
            assert!(self.commands.enqueue(DisplayCommand::Logout));
        }

        fn queue_resume(&self, device_reprobed: bool, new_device_generation: u32) {
            assert!(self.commands.enqueue(DisplayCommand::Resume {
                device_reprobed,
                new_device_generation,
            }));
        }

        fn set_before_credential(&self, hook: impl Fn() + Send + Sync + 'static) {
            *self
                .launcher
                .before_credential
                .lock()
                .expect("before_credential") = Some(Arc::new(hook));
        }

        fn bind_committer_to_manual_clock(&mut self) {
            let clock = self.clock.clone();
            let base = self.clock_base;
            self.manager
                .committer()
                .set_test_clock(move || base + Duration::from_nanos(clock.mono_ns()));
        }

        /// Drop the current display manager and construct a replacement for
        /// the same Seat that shares the seat-level authority, Engine,
        /// trusted input queue, command queue and cleanup executor.
        fn replacement(self) -> Self {
            let Fixture {
                engine,
                auth,
                launcher,
                cleanup,
                commands,
                trusted,
                authority,
                config,
                with_launcher,
                backend_disabled,
                submissions,
                reject_next,
                recorded_system,
                script,
                manager,
                clock,
                clock_base,
            } = self;
            drop(manager);
            let manager = DisplayManager::with_cleanup(
                engine.clone(),
                vec![DisplayOutput {
                    output_id: 1,
                    width: 640,
                    height: 480,
                }],
                config.clone(),
                DisplayManagerDeps {
                    auth: Some(auth.clone() as Arc<dyn Authenticator>),
                    launcher: with_launcher.then(|| launcher.clone() as Arc<dyn SessionLauncher>),
                    trusted: trusted.clone(),
                    commands: Some(commands.clone()),
                    cleanup: cleanup.clone(),
                    authority: authority.clone(),
                },
            );
            Fixture {
                engine,
                auth,
                launcher,
                cleanup,
                commands,
                trusted,
                authority,
                config,
                with_launcher,
                backend_disabled,
                submissions,
                reject_next,
                recorded_system,
                script,
                manager,
                clock,
                clock_base,
            }
        }
    }

    fn code_for(character: char) -> Option<u32> {
        Some(match character {
            'a' => 30,
            'b' => 48,
            'c' => 46,
            'd' => 32,
            'e' => 18,
            'f' => 33,
            'g' => 34,
            'h' => 35,
            'i' => 23,
            'j' => 36,
            'k' => 37,
            'l' => 38,
            'm' => 50,
            'n' => 49,
            'o' => 24,
            'p' => 25,
            'q' => 16,
            'r' => 19,
            's' => 31,
            't' => 20,
            'u' => 22,
            'v' => 47,
            'w' => 17,
            'x' => 45,
            'y' => 21,
            'z' => 44,
            '1' => 2,
            '2' => 3,
            '3' => 4,
            '4' => 5,
            '5' => 6,
            '6' => 7,
            '7' => 8,
            '8' => 9,
            '9' => 10,
            '0' => 11,
            _ => return None,
        })
    }

    fn poll_until(fixture: &mut Fixture, check: impl Fn(&Fixture) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            fixture.manager.poll();
            if check(fixture) {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("condition not reached");
    }

    fn submit_credentials(fixture: &mut Fixture, account: &str) {
        fixture.type_text(account);
        fixture.press(28);
        fixture.type_text("hunter2");
        fixture.press(28);
    }

    fn submit_credentials_tagged(
        fixture: &mut Fixture,
        challenge: GreeterChallenge,
        account: &str,
    ) {
        fixture.type_text_tagged(challenge, account);
        fixture.press_tagged(challenge, 28);
        fixture.type_text_tagged(challenge, "hunter2");
        fixture.press_tagged(challenge, 28);
    }

    /// Hold a real session-close observation in the seat authority so the
    /// cleanup gate stays closed until the returned gate is released.
    fn hold_close(fixture: &Fixture) -> (CloseGate, Receiver<()>, thread::JoinHandle<()>) {
        let closes = Arc::new(AtomicUsize::new(0));
        let timed_out = Arc::new(AtomicBool::new(false));
        let (entered_tx, entered_rx) = channel();
        let (finished_tx, finished_rx) = channel();
        let (resource, gate) = blocking_cleanup_resource_with_completion(
            closes,
            timed_out.clone(),
            Some(entered_tx),
            Some(finished_tx),
            None,
        );
        let (lease, worker) = SessionLease::new();
        let handle = thread::spawn(move || worker.close_after_release(resource));
        fixture.authority.track_blocking_resource(lease.observer());
        lease.release();
        drop(lease);
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("held close must enter on the worker");
        assert!(!timed_out.load(Ordering::SeqCst));
        (gate, finished_rx, handle)
    }

    fn release_held_close(
        gate: CloseGate,
        finished_rx: Receiver<()>,
        handle: thread::JoinHandle<()>,
    ) {
        release_close_gate(&gate);
        finished_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("held close must return after release");
        handle.join().expect("held close worker");
    }

    fn submission_config(generation: &str, timeout: Duration) -> SubmissionConfig {
        SubmissionConfig {
            generation: generation.to_string(),
            login_accept_timeout: timeout,
            pam_service: "seatloom".to_string(),
            fixed_entry: "/usr/libexec/seatloom-session".to_string(),
            user_session_entry: "/usr/libexec/seatloom-session".to_string(),
        }
    }

    /// The submission failed while the trusted screen and input remained
    /// proven: an empty, fillable Greeter form with the generic notice, a
    /// fresh challenge and no stale attempt.
    fn assert_login_unavailable_form(fixture: &Fixture) {
        let view = fixture.manager.view();
        assert_eq!(view.phase(), GreeterPhase::Ready);
        assert_eq!(view.notice(), GreeterNotice::LoginUnavailable);
        assert_eq!(view.status_label(), "LOGIN UNAVAILABLE");
        assert_eq!(view.account(), "");
        assert_eq!(view.secret_len(), 0);
        assert_eq!(
            view.focus(),
            seatloom_core::GreeterFocus::Account,
            "the reset form focuses the account field"
        );
        assert!(view.challenge().is_some());
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Greeter
        );
    }

    fn enter_preparing(fixture: &mut Fixture) -> (u64, u64) {
        fixture.manager.start().expect("start");
        submit_credentials(fixture, "alice");
        poll_until(fixture, |fixture| {
            fixture.manager.view().phase() == GreeterPhase::Preparing
        });
        poll_until(fixture, |fixture| {
            fixture.manager.active_session().is_some()
        });
        let (conn, producer_id) = activate_existing_producer(&fixture.engine, 1, 1);
        fixture.manager.poll();
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Preparing
        );
        (conn, producer_id)
    }

    fn enter_desktop(fixture: &mut Fixture) {
        let (_conn, producer_id) = enter_preparing(fixture);
        {
            let mut engine = fixture.engine.lock().expect("engine");
            let facts = RouteFacts {
                domain: 1,
                producer_id,
                authorization_generation: 1,
            };
            engine.system_mut().first_frame_presented(
                seatloom_core::FirstFrameProof::current(true, true, true, true, true),
                facts,
            );
        }
        fixture.manager.poll();
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Desktop
        );
    }

    struct BlockedResume {
        fixture: Fixture,
        close_count: Arc<AtomicUsize>,
        close_timed_out: Arc<AtomicBool>,
        on_auth_worker: Arc<AtomicBool>,
        close_gate: CloseGate,
        entered_rx: Receiver<()>,
        finished_rx: Receiver<()>,
        starts_before: usize,
        credentials_before: usize,
        sessions_before: usize,
        spawns_before: usize,
    }

    /// Enter a desktop with a live session resource, stop the Seat, drop the
    /// login authorization and issue a Resume. The retired session's close is
    /// held open on the Starter worker, so the Resume must stay on its closed
    /// presentation until that close returns.
    fn blocked_resume() -> BlockedResume {
        let close_timed_out = Arc::new(AtomicBool::new(false));
        let close_count = Arc::new(AtomicUsize::new(0));
        let on_auth_worker = Arc::new(AtomicBool::new(false));
        let (entered_tx, entered_rx) = channel();
        let (finished_tx, finished_rx) = channel();
        let (resource, close_gate) = blocking_cleanup_resource_with_completion(
            close_count.clone(),
            close_timed_out.clone(),
            Some(entered_tx),
            Some(finished_tx),
            Some(on_auth_worker.clone()),
        );
        let cleanup = TestCleanupExecutor::new();
        cleanup.stage(resource);
        let auth = FakeAuth::new(vec![
            AuthDecision::Success {
                identity: identity("alice"),
                session: None,
            },
            AuthDecision::Success {
                identity: identity("alice"),
                session: None,
            },
        ]);
        let mut fixture = Fixture::with_cleanup(auth, true, cleanup);
        enter_desktop(&mut fixture);
        let starts_before = fixture.auth.starts.load(Ordering::SeqCst);
        let credentials_before = fixture.auth.credential_effects.load(Ordering::SeqCst);
        let sessions_before = fixture.auth.session_effects.load(Ordering::SeqCst);
        let spawns_before = fixture.launcher.spawns.load(Ordering::SeqCst);
        fixture.pause();
        fixture.engine.lock().expect("engine").abandon_login(1, 1);
        let before = fixture.submissions();
        fixture.queue_resume(true, 0);
        fixture.manager.poll();
        assert_eq!(
            fixture.submissions(),
            before + 1,
            "resume must present exactly one closed safe frame"
        );
        BlockedResume {
            fixture,
            close_count,
            close_timed_out,
            on_auth_worker,
            close_gate,
            entered_rx,
            finished_rx,
            starts_before,
            credentials_before,
            sessions_before,
            spawns_before,
        }
    }

    fn release_close_gate(gate: &CloseGate) {
        let (lock, cv) = &**gate;
        *lock.lock().expect("close observation lock") = true;
        cv.notify_all();
    }

    #[test]
    fn start_presents_a_safe_greeter_and_binds_a_challenge() {
        let mut fixture = Fixture::new(FakeAuth::new(vec![AuthDecision::Denied]));
        fixture.manager.start().expect("start");
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Greeter
        );
        let engine = fixture.engine.lock().expect("engine");
        let layers = engine.system().trusted_layers(1);
        assert!(layers
            .iter()
            .any(|layer| layer.kind == TrustedLayerKind::SafetyBase));
        assert!(layers
            .iter()
            .any(|layer| layer.kind == TrustedLayerKind::Greeter));
        assert!(engine.system().trusted_coverage_proven(1, 1));
        assert!(engine.system().trusted_challenge().is_some());
    }

    #[test]
    fn without_trusted_input_the_greeter_never_opens_a_submittable_form() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        fixture.manager.config.input_available = false;
        fixture.manager.start().expect("start");
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Unavailable);
        assert_eq!(fixture.manager.view().challenge(), None);
        assert!(!fixture.manager.view().can_submit());
        assert_ne!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Greeter
        );
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn missing_session_launcher_opens_the_form_and_fails_closed_without_a_false_login() {
        let mut fixture = Fixture::without_launcher(FakeAuth::new(vec![AuthDecision::Denied]));
        fixture.manager.start().expect("start");
        // ADR-021 option A: a missing launcher never closes the form at start.
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Ready);
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Greeter
        );
        fixture.type_text("alice");
        fixture.press(28);
        fixture.type_text("hunter2");
        fixture.press(28);
        poll_until(&mut fixture, |fixture| {
            fixture.manager.view().phase() == GreeterPhase::Failed
        });
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Greeter,
            "a denied submission must not reach the desktop"
        );
    }

    #[test]
    fn succeeded_login_prepares_without_claiming_a_desktop() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth);
        fixture.manager.start().expect("start");
        fixture.type_text("alice");
        fixture.press(28);
        fixture.type_text("hunter2");
        fixture.press(28);
        poll_until(&mut fixture, |fixture| {
            fixture.manager.view().phase() == GreeterPhase::Preparing
        });
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Preparing
        );
        poll_until(&mut fixture, |fixture| {
            fixture.manager.active_session().is_some()
        });
        assert_eq!(fixture.manager.active_session(), Some(42));
        assert_eq!(fixture.launcher.launches.lock().expect("launches").len(), 1);
        assert_eq!(fixture.manager.view().secret_len(), 0);
    }

    #[test]
    fn failed_login_clears_the_secret_and_returns_a_fresh_challenge() {
        let mut fixture = Fixture::new(FakeAuth::new(vec![AuthDecision::Denied]));
        fixture.manager.start().expect("start");
        let login_challenge = fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .trusted_challenge()
            .expect("greeter challenge");
        fixture.type_text("alice");
        fixture.press(28);
        fixture.type_text("hunter2");
        fixture.press(28);
        poll_until(&mut fixture, |fixture| {
            fixture.manager.view().phase() == GreeterPhase::Failed
        });
        assert_eq!(fixture.manager.view().secret_len(), 0);
        assert_eq!(
            fixture.manager.view().focus(),
            seatloom_core::GreeterFocus::Account
        );
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Greeter
        );
        assert_ne!(
            Some(login_challenge),
            fixture
                .engine
                .lock()
                .expect("engine")
                .system()
                .trusted_challenge()
        );
        let trace = fixture.engine.lock().expect("engine").trace_json();
        assert!(!trace.contains("hunter2"));
        assert!(!trace.contains("alice"));
    }

    #[test]
    fn cancel_withdraws_the_job_and_ignores_a_late_result() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth);
        fixture.manager.start().expect("start");
        fixture.type_text("alice");
        fixture.press(28);
        fixture.type_text("hunter2");
        fixture.press(28);
        fixture.press(1);
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Cancelled);
        assert_eq!(fixture.manager.view().secret_len(), 0);
        assert_eq!(
            fixture.manager.view().focus(),
            seatloom_core::GreeterFocus::Account
        );
        thread::sleep(Duration::from_millis(30));
        fixture.manager.poll();
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Cancelled);
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Greeter
        );
        assert_eq!(fixture.manager.active_session(), None);
    }

    #[test]
    fn expired_acceptance_withdraws_the_challenge_and_delivers_no_secret() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let release = auth.block_finish();
        let entered = auth.finish_entered.clone();
        let mut fixture = Fixture::new(auth.clone());
        fixture.manager.start().expect("start");
        let first = fixture.manager.view().challenge().expect("challenge");
        fixture.type_text("alice");
        fixture.press(28);
        fixture.type_text("hunter2");
        fixture.press(28);
        // Submission opens one acceptance window; the configured bound elapses
        // while the result is still in flight. The late result must be refused
        // before any secret is delivered and the stale challenge withdrawn.
        poll_until(&mut fixture, |_| entered.load(Ordering::SeqCst) > 0);
        let binding = fixture
            .manager
            .attempt
            .as_ref()
            .and_then(|attempt| attempt.binding)
            .expect("attempt binding");
        let job_id = binding.job_id;
        let handle = binding.handle;
        fixture
            .manager
            .committer()
            .advance_time(Duration::from_secs(10));
        fixture.manager.apply_start_event(StartEvent::AuthResult {
            job_id,
            handle,
            outcome: AuthResultOutcome::Success {
                identity: identity("alice"),
                lease: None,
            },
        });
        drop(release);
        poll_until(&mut fixture, |fixture| fixture.manager.attempt.is_none());
        assert_login_unavailable_form(&fixture);
        let next = fixture.manager.view().challenge().expect("fresh challenge");
        assert_ne!((next.id, next.generation), (first.id, first.generation));
        assert_eq!(fixture.manager.active_session(), None);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
        let trace = fixture.engine.lock().expect("engine").trace_json();
        assert!(
            !trace.contains("hunter2"),
            "no secret may be delivered: {trace}"
        );
        assert!(
            !trace.contains("alice"),
            "no account may be delivered: {trace}"
        );
    }

    #[test]
    fn a_moved_challenge_generation_refuses_the_submission_and_delivers_no_secret() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        fixture.manager.start().expect("start");
        fixture.type_text("alice");
        fixture.press(28);
        fixture.type_text("hunter2");
        // The authority issues a new challenge generation while the filled
        // form still holds the old one; the form is no longer current and
        // must be refused without delivering the secret.
        let engine_before = fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .trusted_challenge();
        {
            let mut engine = fixture.engine.lock().expect("engine");
            engine.system_mut().auth_started();
        }
        let external = fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .trusted_challenge();
        assert_ne!(external, engine_before);
        fixture.press(28);
        poll_until(&mut fixture, |fixture| fixture.manager.attempt.is_none());
        // The attempt never passed the start gate, so the external
        // `Authenticating` challenge is not ours to revoke.
        assert_eq!(
            fixture
                .engine
                .lock()
                .expect("engine")
                .system()
                .trusted_challenge(),
            external,
            "the external Engine challenge must stay untouched"
        );
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Authenticating
        );
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Unavailable);
        assert_eq!(fixture.manager.view().account(), "");
        assert_eq!(fixture.manager.view().secret_len(), 0);
        assert_eq!(fixture.manager.view().step(), GreeterStep::Account);
        assert_eq!(fixture.manager.view().focus(), GreeterFocus::Account);
        assert_eq!(fixture.manager.view().challenge(), None);
        assert!(!fixture.manager.view().can_submit());
        assert!(fixture.manager.attempt.is_none());
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
        let trace = fixture.engine.lock().expect("engine").trace_json();
        assert!(!trace.contains("hunter2") && !trace.contains("alice"));
    }

    #[test]
    fn complete_negative_acceptance_fails_before_any_challenge_or_pam_call() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        fixture.manager.set_acceptance_probe(Arc::new(|| {
            AcceptanceProbeResult::Rejected("fixed entry is not eligible")
        }));
        fixture.manager.start().expect("start");
        let first = fixture.manager.view().challenge().expect("challenge");
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |fixture| fixture.manager.attempt.is_none());
        assert_login_unavailable_form(&fixture);
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
        // A fresh challenge is rotated for the empty retry form, and the
        // failed submission's challenge can never be reused.
        let presented = fixture.manager.view().challenge().expect("fresh challenge");
        assert_ne!(
            (presented.id, presented.generation),
            (first.id, first.generation)
        );
        let next = fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .trusted_challenge()
            .expect("fresh challenge");
        assert_ne!(next, (first.id, first.generation));
        let trace = fixture.engine.lock().expect("engine").trace_json();
        assert!(!trace.contains("hunter2") && !trace.contains("alice"));
    }

    #[test]
    fn pending_acceptance_waits_to_the_submission_deadline_with_zero_pam() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        fixture
            .manager
            .set_acceptance_probe(Arc::new(|| AcceptanceProbeResult::Pending));
        fixture.manager.start().expect("start");
        submit_credentials(&mut fixture, "alice");
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        // Still inside the configured window: partial/no result does not
        // issue a challenge or reset the single deadline.
        fixture.manager.poll();
        fixture
            .manager
            .committer()
            .advance_time(Duration::from_secs(4));
        fixture.manager.poll();
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.manager.view().secret_len(), 7);
        fixture
            .manager
            .committer()
            .advance_time(Duration::from_secs(2));
        fixture.manager.poll_pending_acceptance();
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_login_unavailable_form(&fixture);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
        let trace = fixture.engine.lock().expect("engine").trace_json();
        assert!(!trace.contains("hunter2") && !trace.contains("alice"));
    }

    #[test]
    fn changed_config_generation_during_acceptance_fails_closed() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        fixture.manager.config.config_generation = "gen-1".to_string();
        let live = Arc::new(Mutex::new(Some(submission_config(
            "gen-1",
            Duration::from_secs(5),
        ))));
        let source_live = live.clone();
        let reads = Arc::new(AtomicUsize::new(0));
        let reads_in_source = reads.clone();
        fixture
            .manager
            .set_submission_config_source(Arc::new(move || {
                let value = source_live.lock().expect("submission config").clone();
                reads_in_source.fetch_add(1, Ordering::SeqCst);
                value
            }));
        fixture
            .manager
            .set_acceptance_probe(Arc::new(|| AcceptanceProbeResult::Pending));
        fixture.manager.start().expect("start");
        submit_credentials(&mut fixture, "alice");
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        let wait_deadline = Instant::now() + Duration::from_secs(2);
        while reads.load(Ordering::SeqCst) == 0 {
            assert!(
                Instant::now() < wait_deadline,
                "the acceptance readback never sampled the configuration"
            );
            thread::sleep(Duration::from_millis(1));
        }
        *live.lock().expect("submission config") =
            Some(submission_config("gen-2", Duration::from_secs(5)));
        poll_until(&mut fixture, |fixture| fixture.manager.attempt.is_none());
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_login_unavailable_form(&fixture);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn missing_or_unreadable_configuration_fails_acceptance_immediately() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        fixture
            .manager
            .set_submission_config_source(Arc::new(|| None));
        fixture.manager.start().expect("start");
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |fixture| fixture.manager.attempt.is_none());
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_login_unavailable_form(&fixture);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);

        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        fixture.manager.config.login_accept_timeout = Duration::ZERO;
        fixture.manager.start().expect("start");
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |fixture| fixture.manager.attempt.is_none());
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_login_unavailable_form(&fixture);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn submission_uses_the_current_configuration_pam_service_and_one_deadline() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let release = auth.block_finish();
        let mut fixture = Fixture::new(auth.clone());
        fixture.manager.set_submission_config_source(Arc::new(|| {
            Some(SubmissionConfig {
                generation: "gen-7".to_string(),
                login_accept_timeout: Duration::from_secs(2),
                pam_service: "seatloom-alt".to_string(),
                fixed_entry: "/usr/libexec/seatloom-session".to_string(),
                user_session_entry: "/usr/libexec/seatloom-session".to_string(),
            })
        }));
        fixture.manager.start().expect("start");
        let started = Instant::now();
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |fixture| {
            fixture.auth.starts.load(Ordering::SeqCst) == 1
        });
        let deadline = fixture.manager.attempt.as_ref().expect("attempt").deadline;
        assert!(
            deadline <= started + Duration::from_secs(2) + Duration::from_millis(100),
            "the configured acceptance bound must cap the deadline"
        );
        assert_eq!(
            fixture.auth.seen_pam.lock().expect("pam services").clone(),
            vec!["seatloom-alt".to_string()],
            "the accepted current configuration's PAM service must reach the real start call"
        );
        let attempt = fixture.manager.attempt.as_ref().expect("attempt");
        assert_eq!(
            attempt.deadline, deadline,
            "the attempt keeps the single submission deadline"
        );
        assert_eq!(
            attempt.binding.expect("attempt binding").deadline,
            deadline,
            "the job carries the single submission deadline, not a fresh window"
        );
        drop(release);
    }

    #[test]
    fn generation_change_while_the_start_request_is_held_blocks_pam() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        let live = Arc::new(Mutex::new(Some(submission_config(
            "gen-1",
            Duration::from_secs(5),
        ))));
        let source_live = live.clone();
        fixture
            .manager
            .set_submission_config_source(Arc::new(move || {
                source_live.lock().expect("submission config").clone()
            }));
        let entered = Arc::new(AtomicUsize::new(0));
        let (release_tx, release_rx) = channel::<()>();
        let gate: Arc<Mutex<Option<Receiver<()>>>> = Arc::new(Mutex::new(Some(release_rx)));
        let hook_entered = entered.clone();
        *fixture
            .manager
            .hooks
            .before_start
            .lock()
            .expect("before start hook") = Some(Arc::new(move || {
            hook_entered.fetch_add(1, Ordering::SeqCst);
            if let Some(receiver) = gate.lock().expect("hook gate").take() {
                let _ = receiver.recv();
            }
        }));
        fixture.manager.start().expect("start");
        let first = fixture.manager.view().challenge().expect("challenge");
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |_| entered.load(Ordering::SeqCst) > 0);
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);

        *live.lock().expect("submission config") =
            Some(submission_config("gen-2", Duration::from_secs(5)));
        drop(release_tx);
        // The start boundary itself re-reads the current configuration before
        // calling PAM, even before the display manager poll observes the swap.
        let rejected = fixture
            .manager
            .starter
            .as_ref()
            .expect("starter")
            .events()
            .recv_timeout(Duration::from_secs(2));
        let rejected = rejected.expect("start failure event");
        assert!(matches!(rejected, StartEvent::AuthStartFailed { .. }));
        fixture.manager.apply_start_event(rejected);
        fixture.manager.poll();
        assert_login_unavailable_form(&fixture);
        let next = fixture.manager.view().challenge().expect("fresh challenge");
        assert_ne!((next.id, next.generation), (first.id, first.generation));
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
        let trace = fixture.engine.lock().expect("engine").trace_json();
        assert!(!trace.contains("hunter2") && !trace.contains("alice"));
    }

    #[test]
    fn authority_probe_loss_while_the_start_request_is_held_blocks_pam() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        let probe_authority = Arc::new(AtomicBool::new(true));
        let probe_for_manager = probe_authority.clone();
        fixture.manager.set_acceptance_probe(Arc::new(move || {
            if probe_for_manager.load(Ordering::SeqCst) {
                AcceptanceProbeResult::Accepted
            } else {
                AcceptanceProbeResult::Rejected("human login authority unavailable")
            }
        }));
        let entered = Arc::new(AtomicUsize::new(0));
        let (release_tx, release_rx) = channel::<()>();
        let gate: Arc<Mutex<Option<Receiver<()>>>> = Arc::new(Mutex::new(Some(release_rx)));
        let hook_entered = entered.clone();
        *fixture
            .manager
            .hooks
            .before_start
            .lock()
            .expect("before start hook") = Some(Arc::new(move || {
            hook_entered.fetch_add(1, Ordering::SeqCst);
            if let Some(receiver) = gate.lock().expect("hook gate").take() {
                let _ = receiver.recv();
            }
        }));
        fixture.manager.start().expect("start");
        let first = fixture.manager.view().challenge().expect("challenge");
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |_| entered.load(Ordering::SeqCst) > 0);
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);

        // The protected configuration generation is unchanged; only the live
        // authority probe stops accepting before the start boundary.
        probe_authority.store(false, Ordering::SeqCst);
        drop(release_tx);
        let rejected = fixture
            .manager
            .starter
            .as_ref()
            .expect("starter")
            .events()
            .recv_timeout(Duration::from_secs(2));
        let rejected = rejected.expect("start failure event");
        assert!(matches!(rejected, StartEvent::AuthStartFailed { .. }));
        fixture.manager.apply_start_event(rejected);
        fixture.manager.poll();
        assert_login_unavailable_form(&fixture);
        let next = fixture.manager.view().challenge().expect("fresh challenge");
        assert_ne!((next.id, next.generation), (first.id, first.generation));
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
        let trace = fixture.engine.lock().expect("engine").trace_json();
        assert!(!trace.contains("hunter2") && !trace.contains("alice"));
    }

    #[test]
    fn readback_latency_counts_against_the_single_submission_deadline() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        fixture.manager.set_submission_config_source(Arc::new(|| {
            thread::sleep(Duration::from_millis(500));
            Some(SubmissionConfig {
                generation: "gen-1".to_string(),
                login_accept_timeout: Duration::from_millis(600),
                pam_service: "seatloom".to_string(),
                fixed_entry: "/usr/libexec/seatloom-session".to_string(),
                user_session_entry: "/usr/libexec/seatloom-session".to_string(),
            })
        }));
        fixture
            .manager
            .set_acceptance_probe(Arc::new(|| AcceptanceProbeResult::Pending));
        fixture.manager.start().expect("start");
        let started = Instant::now();
        submit_credentials(&mut fixture, "alice");
        // Readback alone consumes 500 ms of the 600 ms submission window; the
        // remaining 100 ms must not be extended by another full window.
        poll_until(&mut fixture, |fixture| fixture.manager.attempt.is_none());
        assert!(
            started.elapsed() < Duration::from_millis(1050),
            "the readback must count against the single submission deadline: {:?}",
            started.elapsed()
        );
        assert_login_unavailable_form(&fixture);
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn partial_acceptance_results_do_not_extend_and_equal_deadline_expires() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        fixture
            .manager
            .set_acceptance_probe(Arc::new(|| AcceptanceProbeResult::Pending));
        fixture.manager.start().expect("start");
        submit_credentials(&mut fixture, "alice");
        fixture
            .manager
            .committer()
            .advance_time(Duration::from_secs(4));
        fixture.manager.poll_pending_acceptance();
        assert_eq!(fixture.manager.view().secret_len(), 7);
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        // Exactly equal to the configured deadline is already expired.
        fixture
            .manager
            .committer()
            .advance_time(Duration::from_secs(1));
        fixture.manager.poll_pending_acceptance();
        assert_login_unavailable_form(&fixture);
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn authority_probe_loss_during_pending_acceptance_refuses_with_zero_pam() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        let authority_ready = Arc::new(AtomicBool::new(true));
        let probe_ready = authority_ready.clone();
        fixture.manager.set_acceptance_probe(Arc::new(move || {
            if probe_ready.load(Ordering::SeqCst) {
                AcceptanceProbeResult::Pending
            } else {
                AcceptanceProbeResult::Rejected("human login authority unavailable")
            }
        }));
        fixture.manager.start().expect("start");
        let first = fixture.manager.view().challenge().expect("challenge");
        submit_credentials(&mut fixture, "alice");
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        // The protected configuration generation is unchanged; only the live
        // authority probe stops proving the login dependency.
        authority_ready.store(false, Ordering::SeqCst);
        poll_until(&mut fixture, |fixture| fixture.manager.attempt.is_none());
        assert_login_unavailable_form(&fixture);
        let next = fixture.manager.view().challenge().expect("fresh challenge");
        assert_ne!(
            (next.id, next.generation),
            (first.id, first.generation),
            "the failed submission's challenge must not be reusable"
        );
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
        let trace = fixture.engine.lock().expect("engine").trace_json();
        assert!(!trace.contains("hunter2") && !trace.contains("alice"));
    }

    #[test]
    fn held_starter_invalidation_hits_zero_pam_and_empty_form_focus() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        let entered = Arc::new(AtomicUsize::new(0));
        let (release_tx, release_rx) = channel::<()>();
        let gate: Arc<Mutex<Option<Receiver<()>>>> = Arc::new(Mutex::new(Some(release_rx)));
        let hook_entered = entered.clone();
        *fixture
            .manager
            .hooks
            .before_start
            .lock()
            .expect("before start hook") = Some(Arc::new(move || {
            hook_entered.fetch_add(1, Ordering::SeqCst);
            if let Some(receiver) = gate.lock().expect("hook gate").take() {
                let _ = receiver.recv();
            }
        }));
        fixture.manager.start().expect("start");
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |_| entered.load(Ordering::SeqCst) > 0);
        fixture
            .manager
            .committer()
            .advance_time(Duration::from_secs(5));
        fixture.manager.poll();
        // The open starter request is still owned by the attempt; the form
        // stays closed until that request terminates and the owner settles.
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Unavailable);
        assert_eq!(fixture.manager.view().account(), "");
        assert_eq!(fixture.manager.view().secret_len(), 0);
        assert_eq!(fixture.manager.view().step(), GreeterStep::Account);
        assert_eq!(fixture.manager.view().focus(), GreeterFocus::Account);
        assert_eq!(fixture.manager.view().challenge(), None);
        assert!(!fixture.manager.view().can_submit());
        assert!(fixture.manager.attempt.is_some());
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Greeter
        );
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
        drop(release_tx);
        thread::sleep(Duration::from_millis(30));
        fixture.manager.poll();
        assert_login_unavailable_form(&fixture);
        assert!(fixture.manager.attempt.is_none());
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
        let trace = fixture.engine.lock().expect("engine").trace_json();
        assert!(!trace.contains("hunter2") && !trace.contains("alice"));
    }

    #[test]
    fn changed_config_generation_after_challenge_withdraws_it_with_zero_secret() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let release = auth.block_finish();
        let entered = auth.finish_entered.clone();
        let mut fixture = Fixture::new(auth.clone());
        fixture.manager.config.config_generation = "gen-1".to_string();
        let live = Arc::new(Mutex::new(Some(submission_config(
            "gen-1",
            Duration::from_secs(5),
        ))));
        let source_live = live.clone();
        fixture
            .manager
            .set_submission_config_source(Arc::new(move || {
                source_live.lock().expect("submission config").clone()
            }));
        fixture.manager.start().expect("start");
        let first = fixture.manager.view().challenge().expect("challenge");
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |_| entered.load(Ordering::SeqCst) > 0);
        let binding = fixture
            .manager
            .attempt
            .as_ref()
            .and_then(|attempt| attempt.binding)
            .expect("attempt binding");
        let first_challenge = (binding.challenge_id, binding.challenge_generation);
        *live.lock().expect("submission config") =
            Some(submission_config("gen-2", Duration::from_secs(5)));
        // The asynchronous readback reports the swap through the attempt
        // handle and the attempt is revoked before its result arrives.
        poll_until(&mut fixture, |fixture| {
            fixture.manager.view().phase() == GreeterPhase::Unavailable
        });
        drop(release);
        poll_until(&mut fixture, |fixture| fixture.manager.attempt.is_none());
        assert_login_unavailable_form(&fixture);
        let next = fixture.manager.view().challenge().expect("fresh challenge");
        assert_ne!((next.id, next.generation), (first.id, first.generation));
        assert_ne!(
            (next.id, next.generation),
            first_challenge,
            "the withdrawn attempt's challenge must not be reusable"
        );
        assert_eq!(fixture.manager.active_session(), None);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
        let trace = fixture.engine.lock().expect("engine").trace_json();
        assert!(!trace.contains("hunter2") && !trace.contains("alice"));
    }

    #[test]
    fn challenge_issued_acceptance_deadline_refuses_before_any_result_or_secret() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let release = auth.block_finish();
        let entered = auth.finish_entered.clone();
        let mut fixture = Fixture::new(auth.clone());
        fixture.manager.start().expect("start");
        let first = fixture.manager.view().challenge().expect("challenge");
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |_| entered.load(Ordering::SeqCst) > 0);
        // Equality with the submission deadline is already expired; the
        // challenge is withdrawn before any result or secret delivery.
        let timeout = fixture.manager.config.login_accept_timeout;
        fixture.manager.committer().advance_time(timeout);
        fixture.manager.poll();
        // The worker is still in flight, so the owner keeps the form closed.
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Unavailable);
        assert_eq!(fixture.manager.view().account(), "");
        assert_eq!(fixture.manager.view().secret_len(), 0);
        assert_eq!(fixture.manager.view().challenge(), None);
        assert!(!fixture.manager.view().can_submit());
        assert!(fixture.manager.attempt.is_some());
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 1);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.manager.active_session(), None);
        // The late result for the withdrawn attempt can neither deliver a
        // secret nor replace the fresh empty form.
        drop(release);
        poll_until(&mut fixture, |fixture| fixture.manager.attempt.is_none());
        assert_login_unavailable_form(&fixture);
        let next = fixture.manager.view().challenge().expect("fresh challenge");
        assert_ne!((next.id, next.generation), (first.id, first.generation));
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.manager.active_session(), None);
    }

    #[test]
    fn begin_auth_engine_lock_wait_past_deadline_issues_no_challenge_secret_or_pam() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        fixture.manager.start().expect("start");
        let authority = RevocationAuthority::for_seat(1);
        let form = authority.open_form(false, false);
        let mut view = FormView::new(authority.clone(), form);
        let challenge = GreeterChallenge {
            id: 1,
            generation: 1,
        };
        view.set_challenge(Some(challenge));
        view.set_account("alice");
        assert!(view.advance_to_secret());
        for character in "hunter2".chars() {
            view.type_char(character);
        }
        assert!(view.can_submit());
        let challenge_before = fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .trusted_challenge();
        let seat = {
            let engine = fixture.engine.lock().expect("engine");
            SeatBinding {
                seat_id: engine.seat_id(),
                seat_generation: engine.system().lifecycle().seat_generation(),
            }
        };
        let owner = authority.register_owner();
        let config = submission_config("deployment", Duration::from_millis(60));
        let submitted_at = authority.now();
        let handle = authority
            .begin_attempt(
                owner,
                AttemptSpec {
                    seat_generation: Some(seat.seat_generation),
                    view_generation: 0,
                    purpose: GreeterPurpose::Login,
                    form_challenge: challenge,
                    form_attempt_id: view.attempt_id(),
                    form_handle: form,
                    submitted_at,
                    initial_timeout: Duration::from_millis(60),
                    initial_config: config.clone(),
                },
            )
            .expect("attempt handle");
        assert!(authority.mark_accepted(handle));
        let deadline = authority.deadline(handle).expect("deadline");
        // Hold the Engine lock so `commit_begin_auth`'s bounded lock wait cannot
        // complete before the acceptance deadline it is given.
        let _engine_guard = fixture.engine.lock().expect("engine held");
        let binding = SubmitAuthBinding {
            deadline,
            seat,
            purpose: GreeterPurpose::Login,
            form_challenge: challenge,
            attempt_id: view.attempt_id(),
            account: "alice".to_string(),
            config,
            handle: Some(handle),
            view_generation: 0,
        };
        let outcome = fixture.manager.committer().commit_begin_auth(
            &mut view,
            &binding,
            Some(&authority),
            None,
        );
        assert!(
            matches!(outcome, BeginAuthOutcome::Expired),
            "engine lock wait past the deadline must reject before any side effect"
        );
        drop(_engine_guard);
        assert_eq!(
            fixture
                .engine
                .lock()
                .expect("engine")
                .system()
                .trusted_challenge(),
            challenge_before
        );
        assert_eq!(view.secret_len(), 0, "expired form must be sealed empty");
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn begin_auth_after_deadline_with_lock_free_issues_no_challenge_secret_or_pam() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        fixture.manager.start().expect("start");
        let authority = RevocationAuthority::for_seat(1);
        let form = authority.open_form(false, false);
        let mut view = FormView::new(authority.clone(), form);
        let challenge = GreeterChallenge {
            id: 1,
            generation: 1,
        };
        view.set_challenge(Some(challenge));
        view.set_account("alice");
        assert!(view.advance_to_secret());
        for character in "hunter2".chars() {
            view.type_char(character);
        }
        assert!(view.can_submit());
        let challenge_before = fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .trusted_challenge();
        let seat = {
            let engine = fixture.engine.lock().expect("engine");
            SeatBinding {
                seat_id: engine.seat_id(),
                seat_generation: engine.system().lifecycle().seat_generation(),
            }
        };
        let owner = authority.register_owner();
        let config = submission_config("deployment", Duration::from_secs(5));
        let submitted_at = authority.now();
        let handle = authority
            .begin_attempt(
                owner,
                AttemptSpec {
                    seat_generation: Some(seat.seat_generation),
                    view_generation: 0,
                    purpose: GreeterPurpose::Login,
                    form_challenge: challenge,
                    form_attempt_id: view.attempt_id(),
                    form_handle: form,
                    submitted_at,
                    initial_timeout: Duration::from_secs(5),
                    initial_config: config.clone(),
                },
            )
            .expect("attempt handle");
        assert!(authority.mark_accepted(handle));
        let deadline = authority.deadline(handle).expect("deadline");
        // Advance the authority clock past the original deadline while the
        // Engine lock is free: acquiring it after the deadline must still
        // refuse before any challenge, secret delivery or PAM queue.
        authority.advance_clock(Duration::from_secs(5) + Duration::from_millis(1));
        let binding = SubmitAuthBinding {
            deadline,
            seat,
            purpose: GreeterPurpose::Login,
            form_challenge: challenge,
            attempt_id: view.attempt_id(),
            account: "alice".to_string(),
            config,
            handle: Some(handle),
            view_generation: 0,
        };
        let outcome = fixture.manager.committer().commit_begin_auth(
            &mut view,
            &binding,
            Some(&authority),
            None,
        );
        assert!(
            matches!(outcome, BeginAuthOutcome::Expired),
            "acquiring the Engine after the deadline must reject"
        );
        assert_eq!(
            fixture
                .engine
                .lock()
                .expect("engine")
                .system()
                .trusted_challenge(),
            challenge_before
        );
        assert_eq!(view.secret_len(), 0, "expired form must be sealed empty");
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);

        // Calling commit_begin_auth without an authority/handle is sealed and
        // never issues a challenge, consumes a secret or queues PAM.
        let unbacked = SubmitAuthBinding {
            deadline: Instant::now() + Duration::from_secs(5),
            seat,
            purpose: GreeterPurpose::Login,
            form_challenge: challenge,
            attempt_id: 0,
            account: "alice".to_string(),
            config: submission_config("deployment", Duration::from_secs(5)),
            handle: None,
            view_generation: 0,
        };
        let fallback_outcome = fixture
            .manager
            .committer()
            .commit_begin_auth(&mut view, &unbacked, None, None);
        assert!(matches!(fallback_outcome, BeginAuthOutcome::Stale));
        assert_eq!(
            fixture
                .engine
                .lock()
                .expect("engine")
                .system()
                .trusted_challenge(),
            challenge_before
        );
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn lost_authority_proof_at_the_final_gate_issues_no_challenge_secret_or_pam() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        fixture.manager.start().expect("start");
        let authority = RevocationAuthority::for_seat(1);
        let form = authority.open_form(false, false);
        let mut view = FormView::new(authority.clone(), form);
        let challenge = GreeterChallenge {
            id: 1,
            generation: 1,
        };
        view.set_challenge(Some(challenge));
        view.set_account("alice");
        assert!(view.advance_to_secret());
        for character in "hunter2".chars() {
            view.type_char(character);
        }
        assert!(view.can_submit());
        let challenge_before = fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .trusted_challenge();
        let seat = {
            let engine = fixture.engine.lock().expect("engine");
            SeatBinding {
                seat_id: engine.seat_id(),
                seat_generation: engine.system().lifecycle().seat_generation(),
            }
        };
        let owner = authority.register_owner();
        let config = submission_config("deployment", Duration::from_secs(5));
        let submitted_at = authority.now();
        let handle = authority
            .begin_attempt(
                owner,
                AttemptSpec {
                    seat_generation: Some(seat.seat_generation),
                    view_generation: 0,
                    purpose: GreeterPurpose::Login,
                    form_challenge: challenge,
                    form_attempt_id: view.attempt_id(),
                    form_handle: form,
                    submitted_at,
                    initial_timeout: Duration::from_secs(5),
                    initial_config: config.clone(),
                },
            )
            .expect("attempt handle");
        assert!(authority.mark_accepted(handle));
        let deadline = authority.deadline(handle).expect("deadline");
        let binding = SubmitAuthBinding {
            deadline,
            seat,
            purpose: GreeterPurpose::Login,
            form_challenge: challenge,
            attempt_id: view.attempt_id(),
            account: "alice".to_string(),
            config,
            handle: Some(handle),
            view_generation: 0,
        };
        let proof_live = || false;
        let outcome = fixture.manager.committer().commit_begin_auth_nonblocking(
            &mut view,
            &binding,
            Some(&authority),
            None,
            Some(&proof_live),
        );
        assert!(
            matches!(outcome, BeginAuthOutcome::Rejected(_)),
            "a lost authority proof must reject before challenge issuance"
        );
        assert_eq!(
            fixture
                .engine
                .lock()
                .expect("engine")
                .system()
                .trusted_challenge(),
            challenge_before
        );
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_submission_whose_lock_wait_crosses_the_deadline_issues_no_challenge_secret_or_pam() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        let timeout = Duration::from_millis(150);
        fixture.manager.config.login_accept_timeout = timeout;
        fixture.manager.start().expect("start");
        let view_challenge_before = fixture.manager.view().challenge().expect("challenge");
        let engine_challenge_before = fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .trusted_challenge();
        // Another writer keeps the Engine lock past the acceptance deadline.
        // The acceptance task that wants the Seat generation must yield at
        // its original deadline, and the deadline context must expire the
        // attempt without waiting for the lock.
        let engine_for_holder = fixture.engine.clone();
        let (acquired_tx, acquired_rx) = channel();
        let (release_tx, release_rx) = channel::<()>();
        let holder_released = Arc::new(AtomicBool::new(false));
        let released_flag = holder_released.clone();
        let holder = thread::spawn(move || {
            let guard = engine_for_holder.lock().expect("engine held");
            let _ = acquired_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
            released_flag.store(true, Ordering::SeqCst);
            drop(guard);
        });
        acquired_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("holder acquired the Engine lock");
        let submitted_at = Instant::now();
        // Type the credentials and press Return with only the key-down event so
        // the test measures submission itself rather than the
        // subsequent key-up event's `event_is_current` Engine lock check.
        fixture.type_text("alice");
        fixture.press(28);
        fixture.type_text("hunter2");
        fixture.manager.handle_event(&TrustedInputEvent {
            challenge_id: view_challenge_before.id,
            challenge_generation: view_challenge_before.generation,
            device_id: 1,
            kind: "key".to_string(),
            code: 28,
            pressed: true,
            x: 0,
            y: 0,
            contact_id: 0,
            phase: "none".to_string(),
        });
        poll_until(&mut fixture, |fixture| {
            fixture.manager.attempt.as_ref().is_none_or(|attempt| {
                matches!(
                    attempt.phase,
                    AttemptPhase::Invalidated | AttemptPhase::Settling
                )
            })
        });
        assert!(
            submitted_at.elapsed() < Duration::from_millis(500),
            "expiry cleanup waited for the held Engine lock: {:?}",
            submitted_at.elapsed()
        );
        assert!(!holder_released.load(Ordering::SeqCst));
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Unavailable);
        assert_eq!(fixture.manager.view().account(), "");
        assert_eq!(fixture.manager.view().secret_len(), 0);
        assert_eq!(fixture.manager.view().step(), GreeterStep::Account);
        assert_eq!(
            fixture.manager.view().focus(),
            seatloom_core::GreeterFocus::Account
        );
        assert_eq!(fixture.manager.view().challenge(), None);
        if let Some(attempt) = fixture.manager.attempt.as_ref() {
            assert!(matches!(
                attempt.phase,
                AttemptPhase::Invalidated | AttemptPhase::Settling
            ));
            assert!(attempt.binding.is_none());
        }
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
        let _ = release_tx.send(());
        holder.join().expect("holder");
        assert!(holder_released.load(Ordering::SeqCst));
        // Once the Engine lock is free, the recorded recovery intent rotates
        // only the Greeter input challenge and opens an empty form with the
        // generic notice while the trusted path is still proven.
        poll_until(&mut fixture, |fixture| fixture.manager.attempt.is_none());
        assert_login_unavailable_form(&fixture);
        assert_ne!(
            fixture.manager.view().challenge(),
            Some(view_challenge_before),
            "expiry before challenge issuance must recover on a fresh input challenge"
        );
        assert_ne!(
            fixture
                .engine
                .lock()
                .expect("engine")
                .system()
                .trusted_challenge(),
            engine_challenge_before
        );
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Greeter
        );
    }

    #[test]
    fn expired_acceptance_never_shows_the_login_unavailable_form_after_trusted_input_loss() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        let input_available = Arc::new(AtomicBool::new(true));
        let probe = input_available.clone();
        fixture
            .manager
            .set_input_probe(Arc::new(move || probe.load(Ordering::SeqCst)));
        fixture
            .manager
            .set_acceptance_probe(Arc::new(|| AcceptanceProbeResult::Pending));
        fixture.manager.start().expect("start");
        submit_credentials(&mut fixture, "alice");
        assert!(fixture
            .manager
            .attempt
            .as_ref()
            .is_some_and(|attempt| attempt.phase == AttemptPhase::Verifying));
        input_available.store(false, Ordering::SeqCst);
        let timeout = fixture.manager.config.login_accept_timeout;
        fixture.manager.committer().advance_time(timeout);
        fixture.manager.poll_pending_acceptance();
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Unavailable);
        assert_ne!(
            fixture.manager.view().notice(),
            GreeterNotice::LoginUnavailable
        );
        assert_eq!(fixture.manager.view().account(), "");
        assert_eq!(fixture.manager.view().secret_len(), 0);
        assert_eq!(fixture.manager.view().challenge(), None);
        assert!(fixture.manager.attempt.is_none());
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn an_expired_inflight_attempt_clears_the_form_without_waiting_for_the_engine_lock() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let release = auth.block_finish();
        let entered = auth.finish_entered.clone();
        let mut fixture = Fixture::new(auth.clone());
        fixture.manager.start().expect("start");
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |_| entered.load(Ordering::SeqCst) > 0);
        assert!(fixture
            .manager
            .attempt
            .as_ref()
            .is_some_and(|attempt| attempt.phase == AttemptPhase::Running));
        let engine_for_holder = fixture.engine.clone();
        let (acquired_tx, acquired_rx) = channel();
        let holder = thread::spawn(move || {
            let guard = engine_for_holder.lock().expect("engine held");
            let _ = acquired_tx.send(());
            thread::sleep(Duration::from_millis(700));
            drop(guard);
        });
        acquired_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("holder acquired the Engine lock");
        let timeout = fixture.manager.config.login_accept_timeout;
        fixture.manager.committer().advance_time(timeout);
        let expired_at = Instant::now();
        fixture.manager.poll_pending_auth();
        assert!(
            expired_at.elapsed() < Duration::from_millis(500),
            "attempt expiry waited for the held Engine lock: {:?}",
            expired_at.elapsed()
        );
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Unavailable);
        assert_eq!(fixture.manager.view().account(), "");
        assert_eq!(fixture.manager.view().secret_len(), 0);
        assert_eq!(fixture.manager.view().step(), GreeterStep::Account);
        assert_eq!(
            fixture.manager.view().focus(),
            seatloom_core::GreeterFocus::Account
        );
        assert_eq!(fixture.manager.view().challenge(), None);
        let attempt = fixture.manager.attempt.as_ref().expect("attempt");
        assert_eq!(attempt.phase, AttemptPhase::Invalidated);
        assert!(attempt.binding.is_some());
        assert!(attempt.revoke.is_some());
        holder.join().expect("holder");
        drop(release);
        poll_until(&mut fixture, |fixture| fixture.manager.attempt.is_none());
        assert_login_unavailable_form(&fixture);
        assert!(fixture.manager.attempt.is_none());
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.manager.active_session(), None);
    }

    #[test]
    fn readback_past_the_deadline_recovers_on_a_fresh_challenge() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        fixture.manager.set_submission_config_source(Arc::new(|| {
            thread::sleep(Duration::from_millis(120));
            Some(SubmissionConfig {
                generation: "deployment".to_string(),
                login_accept_timeout: Duration::from_millis(60),
                pam_service: "seatloom".to_string(),
                fixed_entry: "/usr/libexec/seatloom-session".to_string(),
                user_session_entry: "/usr/libexec/seatloom-session".to_string(),
            })
        }));
        fixture.manager.start().expect("start");
        let first = fixture.manager.view().challenge().expect("challenge");
        let engine_first = fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .trusted_challenge();
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |fixture| fixture.manager.attempt.is_none());
        assert_login_unavailable_form(&fixture);
        assert_ne!(
            fixture.manager.view().challenge(),
            Some(first),
            "an expired submission during readback must recover on a fresh input challenge"
        );
        assert_ne!(
            fixture
                .engine
                .lock()
                .expect("engine")
                .system()
                .trusted_challenge(),
            engine_first
        );
        assert!(fixture.manager.attempt.is_none());
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn empty_form_submission_is_refused_and_keeps_the_challenge() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        fixture.manager.start().expect("start");
        let challenge = fixture.manager.view().challenge();
        assert!(challenge.is_some());
        // An empty account never advances and never submits.
        fixture.press(28);
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Ready);
        assert_eq!(fixture.manager.view().step(), GreeterStep::Account);
        assert_eq!(fixture.manager.view().challenge(), challenge);
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        // An account without a password never submits either.
        fixture.type_text("alice");
        fixture.press(28);
        assert_eq!(fixture.manager.view().step(), GreeterStep::Secret);
        fixture.press(28);
        assert_eq!(fixture.manager.view().challenge(), challenge);
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn first_projected_account_candidates_are_display_only_and_never_credentials() {
        // The projection is display-only: its opaque references are never
        // carried into a typed submission, which stays the user's own text.
        let mut view = GreeterView::new(false, false);
        view.set_challenge(Some(GreeterChallenge {
            id: 7,
            generation: 3,
        }));
        assert!(!view.selector_visible());
        view.set_account_candidates(vec![
            AccountCandidate {
                display_name: "alice".to_string(),
                opaque_ref: "r1".to_string(),
            },
            AccountCandidate {
                display_name: "bob".to_string(),
                opaque_ref: "r2".to_string(),
            },
        ]);
        assert!(view.selector_visible());
        assert!(view.select_account("r1"));
        assert_eq!(
            view.selected_account().map(|c| c.display_name.clone()),
            Some("alice".to_string())
        );
        // Editing the account field drops the transient selection; a typed
        // submission then carries the typed text, never a projection reference.
        for _ in 0.."alice".len() {
            assert!(view.backspace());
        }
        view.type_char('b');
        view.type_char('o');
        view.type_char('b');
        assert!(view.selected_account().is_none());
        assert!(view.advance_to_secret());
        view.type_char('h');
        view.type_char('u');
        view.type_char('n');
        view.type_char('t');
        view.type_char('e');
        view.type_char('r');
        view.type_char('2');
        let submission = view
            .submit(GreeterChallenge {
                id: 8,
                generation: 4,
            })
            .expect("submission");
        assert_eq!(submission.account, "bob");
        assert!(!submission.account.contains("r1"));
        assert!(!submission.account.contains("r2"));
        assert_eq!(submission.challenge.generation, 4);
    }

    #[test]
    fn lock_uses_a_separate_unlock_challenge_and_prepares_again() {
        let auth = FakeAuth::new(vec![
            AuthDecision::Success {
                identity: identity("alice"),
                session: None,
            },
            AuthDecision::Success {
                identity: identity("alice"),
                session: None,
            },
        ]);
        let mut fixture = Fixture::new(auth);
        fixture.manager.start().expect("start");
        let login_challenge = fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .trusted_challenge()
            .expect("greeter challenge");
        fixture.type_text("alice");
        fixture.press(28);
        fixture.type_text("hunter2");
        fixture.press(28);
        poll_until(&mut fixture, |fixture| {
            fixture.manager.view().phase() == GreeterPhase::Preparing
        });
        poll_until(&mut fixture, |fixture| {
            fixture.manager.active_session().is_some()
        });
        {
            let mut engine = fixture.engine.lock().expect("engine");
            engine.system_mut().producer_activated(true);
            let facts = RouteFacts {
                domain: 1,
                producer_id: 1,
                authorization_generation: 1,
            };
            engine.system_mut().first_frame_presented(
                seatloom_core::FirstFrameProof::current(true, true, true, true, true),
                facts,
            );
        }
        fixture.manager.poll();
        fixture.queue_lock();
        fixture.manager.poll();
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Locked
        );
        assert_eq!(fixture.manager.view().purpose(), GreeterPurpose::Unlock);
        let unlock_challenge = fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .trusted_challenge();
        assert!(unlock_challenge.is_some());
        assert_ne!(Some(login_challenge), unlock_challenge);
        assert!(fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .trusted_layers(1)
            .iter()
            .any(|layer| layer.kind == TrustedLayerKind::LockScreen));
        fixture.type_text("hunter2");
        fixture.press(28);
        poll_until(&mut fixture, |fixture| {
            fixture.manager.view().phase() == GreeterPhase::Preparing
        });
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Preparing
        );
        assert_eq!(fixture.manager.active_session(), Some(42));
    }

    #[test]
    fn lock_retries_one_rejected_surface_before_succeeding() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth);
        enter_desktop(&mut fixture);
        fixture.reject_next_submission();
        fixture.queue_lock();
        fixture.manager.poll();
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Locked
        );
    }

    #[test]
    fn persistent_rejection_isolates_instead_of_dropping_the_request() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth);
        enter_desktop(&mut fixture);
        fixture.reject_next_submission();
        fixture.reject_next_submission();
        fixture.queue_lock();
        fixture.manager.poll();
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Quarantined
        );
    }

    #[test]
    fn logout_retries_one_rejected_surface_before_succeeding() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth);
        enter_desktop(&mut fixture);
        fixture.reject_next_submission();
        fixture.queue_logout();
        fixture.manager.poll();
        assert!(matches!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Retiring | SeatState::Greeter
        ));
    }

    #[test]
    fn logout_and_host_channel_eof_interleave_without_lock_inversion_or_rebuild() {
        use seatloom_domain_host::{ControlChannel, ControlPeer, HostScope, ProcessIdentity};

        use crate::domain;
        use crate::domain_supervision::DomainHostLaunch;
        use crate::proc::{process_group, process_start_time};
        use std::process;

        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth);
        enter_desktop(&mut fixture);

        let dir = tempfile::tempdir().expect("supervision dir");
        let marker = dir.path().join("host-spawn-attempted");
        let script = dir.path().join("forbidden-rebuild.sh");
        std::fs::write(
            &script,
            format!("#!/bin/sh\ntouch '{}'\n", marker.display()),
        )
        .expect("write rebuild marker script");
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
                .expect("script mode");
        }
        let engine = fixture.engine.clone();
        let hosts = domain::new_service_with_supervision(
            Some(domain::self_binding()),
            Some(DomainHostLaunch {
                executable: script,
                display_min: 41_000,
                display_max: 41_010,
                attach_timeout: Duration::from_millis(200),
                stop_timeout: Duration::from_millis(200),
            }),
            dir.path().join("host.sock"),
            Some(engine.clone()),
        );
        let pid = process::id();
        let host_uid = nix::unistd::getuid().as_raw();
        let start_time = process_start_time(pid).expect("host start time");
        let group = process_group(pid).expect("host group");
        let scope = HostScope {
            login_instance: 1,
            login_generation: 1,
            domain: 1,
            seat: 1,
            uid: host_uid,
        };
        domain::register_login(&hosts, scope).expect("register login scope");
        let generation = {
            let mut guard = hosts.lock().expect("domain host lock");
            guard
                .start_host_with_renderer(
                    domain::self_peer(),
                    1,
                    ProcessIdentity {
                        pid,
                        start_time,
                        uid: host_uid,
                        supervised_instance: group,
                    },
                    1,
                )
                .expect("install current host")
                .host_generation
        };
        let before_authority = hosts
            .lock()
            .expect("domain host lock")
            .authority_view(1)
            .authority_generation;
        fixture.manager.set_domain_hosts(hosts.clone());

        // Pause logout after it holds Engine and before it takes Hosts. Host
        // EOF must then wait on Engine without holding Hosts; the old order
        // would take Hosts first and deadlock against logout.
        let logout_holds_engine = Arc::new(std::sync::Barrier::new(2));
        let release_logout = Arc::new(std::sync::Barrier::new(2));
        {
            let held = logout_holds_engine.clone();
            let release = release_logout.clone();
            fixture
                .manager
                .committer()
                .set_before_domain_revoke(move || {
                    held.wait();
                    release.wait();
                });
        }
        let (logout_tx, logout_rx) = channel();
        let logout_thread = thread::spawn(move || {
            fixture.queue_logout();
            fixture.manager.poll();
            let _ = logout_tx.send(());
            fixture
        });
        logout_holds_engine.wait();

        let eof_hosts = hosts.clone();
        let eof_engine = engine.clone();
        let (eof_tx, eof_rx) = channel();
        let eof_thread = thread::spawn(move || {
            let peer = ControlPeer {
                channel: ControlChannel::Host,
                pid,
                start_time,
                uid: host_uid,
            };
            let result = crate::domain::settle_host_channel_eof(
                &eof_hosts,
                &eof_engine,
                peer,
                Some((1, generation)),
            );
            let _ = eof_tx.send(result);
        });
        let mut eof_holds_hosts = false;
        let probe_deadline = Instant::now() + Duration::from_millis(250);
        while Instant::now() < probe_deadline {
            match hosts.try_lock() {
                Ok(guard) => {
                    drop(guard);
                    thread::sleep(Duration::from_millis(5));
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    eof_holds_hosts = true;
                    break;
                }
                Err(std::sync::TryLockError::Poisoned(_)) => panic!("host lock poisoned"),
            }
        }
        release_logout.wait();
        let eof_result = eof_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("host EOF must return boundedly");
        logout_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("logout must return boundedly");
        eof_thread.join().expect("host EOF thread");
        let fixture = logout_thread.join().expect("logout thread");
        assert!(
            !eof_holds_hosts,
            "Host EOF must wait on Engine before taking Hosts"
        );
        assert_eq!(
            eof_result, None,
            "after explicit retirement the same old generation must not settle twice"
        );
        {
            let guard = hosts.lock().expect("domain host lock");
            assert_eq!(
                guard.authority_view(1).authority_generation,
                before_authority + 1,
                "the old generation settles exactly once"
            );
            assert!(guard.current_host(1).is_none());
            assert!(guard.supervisor().scope(1).is_none());
        }
        {
            let engine = fixture.engine.lock().expect("engine lock");
            assert!(!engine.active_producer_for(1));
            assert!(
                matches!(
                    engine.system().state(),
                    SeatState::Greeter | SeatState::Retiring
                ),
                "logout must leave the Seat out of the revoked domain: {:?}",
                engine.system().state()
            );
        }
        thread::sleep(Duration::from_millis(200));
        assert!(
            !marker.exists(),
            "explicit retirement must not launch a replacement host"
        );
    }

    #[test]
    fn paused_logout_keeps_the_active_session_and_authorization_consistent() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth);
        enter_desktop(&mut fixture);
        assert_eq!(fixture.manager.active_session(), Some(42));
        {
            let mut engine = fixture.engine.lock().expect("engine");
            engine.system_mut().suspend();
            assert!(engine.system().lifecycle().authorized_login().is_some());
        }
        fixture.queue_logout();
        fixture.manager.poll();
        assert_eq!(fixture.manager.active_session(), Some(42));
        let engine = fixture.engine.lock().expect("engine");
        assert_eq!(engine.system().state(), SeatState::Paused);
        assert!(engine.system().lifecycle().authorized_login().is_some());
        assert!(engine.active_producer_for(1));
    }

    #[test]
    fn paused_seat_ignores_form_input_without_pam_or_spawn() {
        let mut fixture = Fixture::new(FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]));
        fixture.manager.start().expect("start");
        fixture.pause();
        fixture.type_text("alice");
        fixture.press(28);
        fixture.type_text("hunter2");
        fixture.press(28);
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.launcher.spawns.load(Ordering::SeqCst), 0);
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Paused
        );
    }

    #[test]
    fn paused_redraw_is_deferred_without_backend_or_challenge_change() {
        let mut fixture = Fixture::new(FakeAuth::new(vec![AuthDecision::Denied]));
        fixture.manager.start().expect("start");
        fixture
            .engine
            .lock()
            .expect("engine")
            .system_mut()
            .suspend();
        // Suspension withdraws the challenge and seals effects; the redraw must not
        // bring either back.
        let challenge_before = fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .trusted_challenge();
        assert!(challenge_before.is_none());
        let before = fixture.submissions();
        fixture.manager.dirty = true;
        fixture.manager.poll();
        assert_eq!(fixture.submissions(), before);
        assert!(fixture.manager.dirty);
        assert_eq!(
            fixture
                .engine
                .lock()
                .expect("engine")
                .system()
                .trusted_challenge(),
            challenge_before
        );
    }

    #[test]
    fn redraw_started_before_a_pause_completes_once_then_the_pause_publishes() {
        let mut fixture = Fixture::new(FakeAuth::new(vec![AuthDecision::Denied]));
        fixture.manager.start().expect("start");
        fixture.manager.dirty = true;
        let before = fixture.submissions();
        fixture.manager.poll();
        assert_eq!(fixture.submissions(), before + 1);
        {
            let mut engine = fixture.engine.lock().expect("engine");
            engine.system_mut().suspend();
        }
        fixture.manager.poll();
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Paused
        );
        assert_eq!(fixture.submissions(), before + 1);
    }

    #[test]
    fn uncertain_system_frame_isolates_without_a_success_flip() {
        let mut fixture = Fixture::new(FakeAuth::new(vec![AuthDecision::Denied]));
        fixture.manager.start().expect("start");
        fixture.set_backend_disabled(true);
        fixture.manager.dirty = true;
        fixture.manager.poll();
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Quarantined
        );
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Unavailable);
        assert!(!fixture.manager.dirty);
    }

    #[test]
    fn resume_after_a_pause_presents_exactly_one_safe_frame_then_publishes() {
        let mut fixture = Fixture::new(FakeAuth::new(vec![AuthDecision::Denied]));
        fixture.manager.start().expect("start");
        fixture.pause();
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Paused
        );
        let before = fixture.submissions();
        fixture.queue_resume(true, 0);
        fixture.manager.poll();
        assert_eq!(fixture.submissions(), before + 1);
        let engine = fixture.engine.lock().expect("engine");
        assert_eq!(engine.system().state(), SeatState::Greeter);
        assert!(engine.system().trusted_challenge().is_some());
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Ready);
    }

    #[test]
    fn formal_cooperative_pause_then_proven_resume_presents_safe_frame_before_reopen() {
        let mut fixture = Fixture::new(FakeAuth::new(vec![AuthDecision::Denied]));
        fixture.manager.start().expect("start");
        fixture.recorded_system.lock().expect("recorded").clear();
        let before = fixture.submissions();
        fixture.formal_pause();
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Paused
        );
        let gate = fixture.manager.gate();
        assert!(gate.effect_latch_sealed());
        assert!(!gate.force_sealed());

        let generation = fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .device_generation()
            + 1;
        fixture.queue_resume(true, generation);
        fixture.manager.poll();

        assert_eq!(
            fixture.submissions(),
            before + 1,
            "the proven resume must commit its safe frame before reopening the gate"
        );
        assert_eq!(
            fixture.recorded_system.lock().expect("recorded").len(),
            1,
            "the safe frame must reach the backend before the gate opens"
        );
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Greeter
        );
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Ready);
        assert!(!gate.effect_latch_sealed());
        assert!(!gate.force_sealed());
        assert!(!gate.is_sealed());
    }

    #[test]
    fn permanent_force_seal_refuses_resume_with_zero_frames_and_no_reopen() {
        {
            let mut fixture = Fixture::new(FakeAuth::new(vec![AuthDecision::Denied]));
            fixture.manager.start().expect("start");
            fixture.formal_pause();
            let gate = fixture.manager.gate();
            gate.force_seal_without_wait();
            fixture.recorded_system.lock().expect("recorded").clear();
            let before = fixture.submissions();
            let generation = fixture
                .engine
                .lock()
                .expect("engine")
                .system()
                .device_generation()
                + 1;
            fixture.queue_resume(true, generation);
            fixture.manager.poll();
            assert_eq!(
                fixture.submissions(),
                before,
                "a permanent retirement that won first must publish no resume frame"
            );
            assert!(fixture.recorded_system.lock().expect("recorded").is_empty());
            assert_eq!(
                fixture.engine.lock().expect("engine").system().state(),
                SeatState::Paused
            );
            assert!(gate.force_sealed());
            assert!(gate.is_sealed());
        }

        {
            let mut fixture = Fixture::new(FakeAuth::new(vec![AuthDecision::Denied]));
            fixture.manager.start().expect("start");
            fixture.formal_pause();
            fixture.recorded_system.lock().expect("recorded").clear();
            let before = fixture.submissions();
            let gate = fixture.manager.gate();
            let force_gate = gate.clone();
            gate.set_after_publish_check(move || force_gate.force_seal_without_wait());
            let generation = fixture
                .engine
                .lock()
                .expect("engine")
                .system()
                .device_generation()
                + 1;
            fixture.queue_resume(true, generation);
            fixture.manager.poll();
            assert_eq!(
                fixture.submissions(),
                before,
                "a force seal after the early resume check must refuse the backend write"
            );
            assert!(fixture.recorded_system.lock().expect("recorded").is_empty());
            assert_eq!(
                fixture.engine.lock().expect("engine").system().state(),
                SeatState::Paused
            );
            assert!(gate.force_sealed());
            assert!(gate.is_sealed());
        }
    }

    #[test]
    fn resume_after_rollback_redecides_to_greeter_in_one_commit() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth);
        enter_desktop(&mut fixture);
        assert_eq!(fixture.manager.active_session(), Some(42));
        fixture.pause();
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Paused
        );
        // The login was rolled back while the Seat was stopped: authorization
        // is withdrawn, but the old session object still exists locally.
        fixture.engine.lock().expect("engine").abandon_login(1, 1);
        let before = fixture.submissions();
        fixture.queue_resume(true, 0);
        fixture.manager.poll();
        assert_eq!(fixture.submissions(), before + 1);
        {
            let engine = fixture.engine.lock().expect("engine");
            assert_eq!(engine.system().state(), SeatState::Greeter);
            assert!(engine.system().trusted_challenge().is_some());
            assert_eq!(engine.login_count(), 0);
        }
        // The retained session is not treated as authorization: it is handed
        // out and terminated, and no second resume waits for another event.
        assert_eq!(fixture.manager.active_session(), None);
        assert!(fixture.launcher.terminated.load(Ordering::SeqCst));
        fixture.manager.poll();
        assert_eq!(fixture.submissions(), before + 1);
    }

    #[test]
    fn resume_reactivates_the_retained_producer_and_reaches_desktop() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth);
        enter_desktop(&mut fixture);
        fixture.pause();
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Paused
        );
        let before = fixture.submissions();
        fixture.queue_resume(true, 0);
        fixture.manager.poll();
        assert_eq!(fixture.submissions(), before + 1);
        // The retained producer is re-activated in the resume commit, so the
        // seat leaves `Recovering` instead of stalling there.
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Preparing
        );
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Preparing);
        assert_eq!(fixture.manager.active_session(), Some(42));
        {
            let mut engine = fixture.engine.lock().expect("engine");
            engine.system_mut().first_frame_presented(
                seatloom_core::FirstFrameProof::current(true, true, true, true, true),
                RouteFacts {
                    domain: 1,
                    producer_id: 1,
                    authorization_generation: 1,
                },
            );
        }
        fixture.manager.poll();
        let engine = fixture.engine.lock().expect("engine");
        assert_eq!(engine.system().state(), SeatState::Desktop);
        assert!(!engine.system().is_normal_input_sealed());
    }

    #[test]
    fn logout_rejection_does_not_reopen_the_revoked_domain() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth);
        enter_desktop(&mut fixture);
        fixture.reject_next_submission();
        fixture.reject_next_submission();
        fixture.queue_logout();
        fixture.manager.poll();
        let engine = fixture.engine.lock().expect("engine");
        assert_eq!(engine.system().state(), SeatState::Quarantined);
        assert!(!engine.active_producer_for(1));
        assert_eq!(engine.login_count(), 1);
    }

    #[test]
    fn control_plane_loss_seals_and_isolates_without_a_second_writer() {
        let mut fixture = Fixture::new(FakeAuth::new(vec![AuthDecision::Denied]));
        fixture.manager.start().expect("start");
        let pause_before = fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .lifecycle()
            .pause_generation();
        assert!(fixture.commands.enqueue(DisplayCommand::Authority(
            AuthorityKind::ControlPlaneLost {
                safe_state_proven: true,
            }
        )));
        fixture.manager.poll();
        let engine = fixture.engine.lock().expect("engine");
        assert_eq!(engine.system().state(), SeatState::Paused);
        assert!(engine.system().lifecycle().pause_generation() > pause_before);
        assert!(engine.system().lifecycle().effects_sealed());
        assert!(fixture.manager.gate().effect_latch_sealed());
    }

    #[test]
    fn resume_with_an_explicit_device_generation_presents_once() {
        let mut fixture = Fixture::new(FakeAuth::new(vec![AuthDecision::Denied]));
        fixture.manager.start().expect("start");
        fixture.pause();
        let generation = fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .device_generation()
            + 1;
        let before = fixture.submissions();
        fixture.queue_resume(true, generation);
        fixture.manager.poll();
        assert_eq!(fixture.submissions(), before + 1);
        {
            let engine = fixture.engine.lock().expect("engine");
            assert_eq!(engine.system().state(), SeatState::Greeter);
            assert_eq!(engine.system().device_generation(), generation);
        }
        fixture.manager.poll();
        assert_eq!(fixture.submissions(), before + 1);
    }

    #[test]
    fn credential_for_a_withdrawn_session_job_is_refused_and_the_child_is_reclaimed() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth);
        let engine = fixture.engine.clone();
        fixture.set_before_credential(move || {
            // A pause lands between the start boundary and credential
            // issuance, so the job is withdrawn before it can sign anything.
            engine.lock().expect("engine").system_mut().suspend();
        });
        fixture.manager.start().expect("start");
        fixture.type_text("alice");
        fixture.press(28);
        fixture.type_text("hunter2");
        fixture.press(28);
        poll_until(&mut fixture, |fixture| {
            fixture.manager.view().phase() == GreeterPhase::Failed
        });
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Paused
        );
        assert_eq!(fixture.engine.lock().expect("engine").login_count(), 0);
        assert_eq!(fixture.manager.active_session(), None);
        assert!(fixture.launcher.terminated.load(Ordering::SeqCst));
        assert_eq!(fixture.launcher.spawns.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn credential_is_refused_when_the_effect_latch_seals_before_issuance() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth);
        let gate = fixture.manager.gate();
        fixture.set_before_credential(move || {
            // The lock-free terminal latch is sealed after the session start
            // boundary and before credential issuance, with no Engine
            // transition involved: the credential closure must re-read the
            // same latch while holding its own locks.
            gate.seal_effect_latch();
        });
        fixture.manager.start().expect("start");
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |fixture| {
            fixture.launcher.terminated.load(Ordering::SeqCst)
                || !fixture
                    .launcher
                    .launches
                    .lock()
                    .expect("launches")
                    .is_empty()
        });
        fixture.manager.poll();
        assert!(fixture.launcher.terminated.load(Ordering::SeqCst));
        assert!(fixture
            .launcher
            .launches
            .lock()
            .expect("launches")
            .is_empty());
        let engine = fixture.engine.lock().expect("engine");
        // Credential issuance was refused after the latch sealed, so the
        // child never became a usable launch and the Seat never left
        // preparation.
        assert_eq!(engine.system().state(), SeatState::Preparing);
        drop(engine);
        assert_eq!(fixture.manager.active_session(), None);
        assert_eq!(fixture.launcher.spawns.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn pause_during_preparation_abandons_pending_session_and_marks_launch_failed() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth);
        let (entered_tx, entered_rx) = channel::<()>();
        let (release_tx, release_rx) = channel::<()>();
        let release_rx = Mutex::new(release_rx);
        fixture.set_before_credential(move || {
            let _ = entered_tx.send(());
            let _ = release_rx
                .lock()
                .expect("release receiver")
                .recv_timeout(Duration::from_secs(5));
        });
        fixture.manager.start().expect("start");
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |fixture| {
            fixture.manager.pending_session.is_some()
        });
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("session preparation reached credential boundary");
        fixture.pause();
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Paused
        );
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Failed);
        assert!(fixture.manager.pending_session.is_none());
        release_tx.send(()).expect("release session worker");
        poll_until(&mut fixture, |fixture| {
            fixture.launcher.terminated.load(Ordering::SeqCst)
        });
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Failed);
        assert_eq!(fixture.manager.active_session(), None);
    }

    #[test]
    fn authority_loss_entries_seal_before_their_transition() {
        let mut fixture = Fixture::new(FakeAuth::new(vec![AuthDecision::Denied]));
        fixture.manager.start().expect("start");
        let challenge_before = fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .lifecycle()
            .pause_generation();
        assert!(fixture
            .commands
            .enqueue(DisplayCommand::Authority(AuthorityKind::GpuReset)));
        fixture.manager.poll();
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Quarantined
        );
        assert!(
            fixture
                .engine
                .lock()
                .expect("engine")
                .system()
                .lifecycle()
                .pause_generation()
                > challenge_before
        );
        assert!(fixture.manager.gate().effect_latch_sealed());
    }

    #[test]
    fn launch_failure_returns_an_operable_greeter() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth);
        fixture.launcher.fail.store(true, Ordering::SeqCst);
        fixture.manager.start().expect("start");
        fixture.type_text("alice");
        fixture.press(28);
        fixture.type_text("hunter2");
        fixture.press(28);
        poll_until(&mut fixture, |fixture| {
            fixture.manager.view().phase() == GreeterPhase::Failed
        });
        assert_eq!(fixture.manager.view().status_label(), "LOGIN FAILED");
        assert_eq!(
            fixture.manager.view().focus(),
            seatloom_core::GreeterFocus::Account
        );
        assert_eq!(fixture.manager.view().secret_len(), 0);
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Greeter
        );
        assert!(fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .trusted_challenge()
            .is_some());
        fixture.launcher.fail.store(false, Ordering::SeqCst);
        fixture.type_text("alice");
        fixture.press(28);
        fixture.type_text("hunter2");
        assert!(fixture.manager.view().can_submit());
    }

    #[test]
    fn preparation_timeout_withdraws_the_starting_session() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth);
        fixture.manager.config.preparation_timeout = Duration::from_millis(500);
        *fixture.launcher.delay.lock().expect("delay") = Duration::from_millis(1500);
        fixture.manager.start().expect("start");
        fixture.type_text("alice");
        fixture.press(28);
        fixture.type_text("hunter2");
        fixture.press(28);
        poll_until(&mut fixture, |fixture| {
            fixture.manager.view().phase() == GreeterPhase::Failed
        });
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Greeter
        );
        poll_until(&mut fixture, |fixture| {
            fixture.launcher.terminated.load(Ordering::SeqCst)
        });
        assert!(fixture.launcher.terminated.load(Ordering::SeqCst));
    }

    #[test]
    fn session_ready_retries_after_a_transient_busy_commit_before_timeout() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth);
        fixture.manager.config.preparation_timeout = Duration::from_millis(300);
        fixture.manager.committer.force_next_session_ready_busy();
        fixture.manager.start().expect("start");
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |fixture| {
            fixture.manager.active_session().is_some()
        });
        assert!(!fixture.launcher.terminated.load(Ordering::SeqCst));
    }

    fn install_current_domain_host(fixture: &mut Fixture) -> crate::domain::SharedDomainHosts {
        use crate::domain;
        use crate::proc::{process_group, process_start_time};
        use seatloom_domain_host::{HostScope, ProcessIdentity};

        let hosts = domain::new_service(Some(domain::self_binding()));
        let pid = std::process::id();
        let uid = nix::unistd::getuid().as_raw();
        let start_time = process_start_time(pid).expect("host start time");
        let group = process_group(pid).expect("host process group");
        let scope = HostScope {
            login_instance: 1,
            login_generation: 1,
            domain: 1,
            seat: 1,
            uid,
        };
        domain::register_login(&hosts, scope).expect("register login scope");
        hosts
            .lock()
            .expect("domain host lock")
            .start_host_with_renderer(
                domain::self_peer(),
                1,
                ProcessIdentity {
                    pid,
                    start_time,
                    uid,
                    supervised_instance: group,
                },
                1,
            )
            .expect("install current host");
        fixture.manager.set_domain_hosts(hosts.clone());
        hosts
    }

    #[test]
    fn session_start_timeout_retires_the_registered_domain_host() {
        let mut alice = identity("alice");
        alice.uid = nix::unistd::getuid().as_raw();
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: alice,
            session: None,
        }]);
        let mut fixture = Fixture::new(auth);
        fixture.manager.config.preparation_timeout = Duration::from_millis(300);
        *fixture.launcher.delay.lock().expect("delay") = Duration::from_millis(1200);
        let hosts = install_current_domain_host(&mut fixture);
        fixture.manager.start().expect("start");
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |fixture| {
            fixture.manager.view().phase() == GreeterPhase::Failed
        });
        let guard = hosts.lock().expect("domain host lock");
        assert!(guard.current_host(1).is_none());
        assert!(guard.supervisor().scope(1).is_none());
    }

    #[test]
    fn slow_authentication_times_out_and_a_late_result_is_ignored() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let release = auth.block_finish();
        let entered = auth.finish_entered.clone();
        let mut fixture = Fixture::new(auth);
        fixture.bind_committer_to_manual_clock();
        fixture.manager.start().expect("start");
        fixture.type_text("alice");
        fixture.press(28);
        fixture.type_text("hunter2");
        fixture.press(28);
        poll_until(&mut fixture, |_| entered.load(Ordering::SeqCst) > 0);
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Authenticating);
        let timeout = fixture.manager.config.login_accept_timeout;
        fixture.clock.advance(timeout.as_nanos() as u64);
        fixture.manager.poll();
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Unavailable);
        assert_eq!(fixture.manager.view().account(), "");
        assert_eq!(fixture.manager.view().secret_len(), 0);
        assert_eq!(fixture.manager.view().challenge(), None);
        assert!(!fixture.manager.view().can_submit());
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.engine.lock().expect("engine").login_count(), 0);
        assert!(fixture.manager.attempt.is_some());
        drop(release);
        poll_until(&mut fixture, |fixture| fixture.manager.attempt.is_none());
        assert_login_unavailable_form(&fixture);
        assert_eq!(fixture.manager.active_session(), None);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.engine.lock().expect("engine").login_count(), 0);
    }

    #[test]
    fn pointer_cancel_cancels_an_inflight_attempt_and_ignores_its_result() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let release = auth.block_finish();
        let entered = auth.finish_entered.clone();
        let mut fixture = Fixture::new(auth);
        fixture.manager.start().expect("start");
        fixture.type_text("alice");
        fixture.press(28);
        fixture.type_text("hunter2");
        fixture.press(28);
        poll_until(&mut fixture, |_| entered.load(Ordering::SeqCst) > 0);
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Authenticating);
        let layout = fixture.manager.view.layout(640, 480);
        let challenge = fixture.manager.view().challenge().expect("challenge");
        fixture.manager.handle_event(&TrustedInputEvent {
            challenge_id: challenge.id,
            challenge_generation: challenge.generation,
            device_id: 1,
            kind: "button".to_string(),
            code: 0,
            pressed: true,
            x: (layout.cancel.x + 4) as i32,
            y: (layout.cancel.y + 4) as i32,
            contact_id: 0,
            phase: "none".to_string(),
        });
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Cancelled);
        drop(release);
        thread::sleep(Duration::from_millis(20));
        fixture.manager.poll();
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Cancelled);
        assert_eq!(fixture.manager.active_session(), None);
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Greeter
        );
    }

    #[test]
    fn session_exit_after_desktop_returns_to_the_greeter() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth);
        enter_desktop(&mut fixture);
        fixture.launcher.exits.store(true, Ordering::SeqCst);
        poll_until(&mut fixture, |fixture| {
            fixture.engine.lock().expect("engine").system().state() == SeatState::Greeter
        });
        assert!(fixture.launcher.terminated.load(Ordering::SeqCst));
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Ready);
        assert_eq!(fixture.manager.active_session(), None);
    }

    #[test]
    fn sealed_seat_refuses_producer_trusted_and_first_frame_entries() {
        let mut fixture = Fixture::new(FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]));
        let (conn, producer_id) = enter_preparing(&mut fixture);
        let before = fixture.submissions();
        // Exercise the Engine's own lifecycle seal; the DM/starter latch is a
        // separate linearization aid and does not cover producer/input paths.
        fixture.engine.lock().expect("engine").seal_effects();
        assert!(fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .trusted_challenge()
            .is_none());
        let routed = fixture.engine.lock().expect("engine").route_device_event(
            1,
            &DeviceEvent::Input {
                device_id: 1,
                kind: InputKind::Keyboard,
                payload: None,
            },
        );
        assert!(matches!(
            routed,
            Some(seatloom_core::RouteDecision::Dropped(
                seatloom_core::DropReason::Sealed
            ))
        ));
        {
            let mut engine = fixture.engine.lock().expect("engine");
            let activated = engine.system_mut().producer_activated(true);
            assert!(activated.reason.is_some());
            let frame = engine.system_mut().first_frame_presented(
                seatloom_core::FirstFrameProof::current(true, true, true, true, true),
                RouteFacts {
                    domain: 1,
                    producer_id,
                    authorization_generation: 1,
                },
            );
            assert_ne!(frame.state, SeatState::Desktop);
        }
        let outcome = fixture.engine.lock().expect("engine").handle(
            conn,
            Inbound {
                message: Message::SubmitBuffer(SubmitBuffer {
                    frame_id: 9,
                    output_id: 1,
                    output_generation: 1,
                    capability_generation: 1,
                    buffer_id: 1,
                    buffer_generation: 1,
                    content_revision: 1,
                    damage: Vec::new(),
                    desired_present_time_ns: None,
                    acquire_fence_slot: 0,
                    color_space: None,
                    transfer_function: None,
                    transform: None,
                    host_generation: None,
                    launch_id: None,
                    window: None,
                    view: None,
                    host_hit_revision: None,
                }),
                request_id: 9,
                generation: 0,
                fds: Vec::new(),
            },
        );
        let detail = outcome
            .out
            .iter()
            .find_map(|wire| match &wire.message {
                Message::Error(err) => err.detail.clone(),
                _ => None,
            })
            .unwrap_or_default();
        assert!(detail.contains("effects sealed"), "{detail}");
        assert_eq!(fixture.submissions(), before);
    }

    #[test]
    fn resume_reopens_the_start_gate_for_a_new_attempt() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        fixture.manager.start().expect("start");
        fixture.pause();
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Paused
        );
        fixture.queue_resume(true, 0);
        fixture.manager.poll();
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Greeter
        );
        let starts = auth.starts.load(Ordering::SeqCst);
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |fixture| {
            fixture.manager.active_session().is_some()
        });
        assert_eq!(auth.starts.load(Ordering::SeqCst), starts + 1);
        assert_eq!(fixture.engine.lock().expect("engine").login_count(), 1);
    }

    #[test]
    fn a_late_authentication_before_pause_and_resume_cannot_authorize() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let release = auth.block_finish();
        let entered = auth.finish_entered.clone();
        let mut fixture = Fixture::new(auth);
        fixture.manager.start().expect("start");
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |_| entered.load(Ordering::SeqCst) > 0);
        fixture.pause();
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Paused
        );
        fixture.queue_resume(true, 0);
        fixture.manager.poll();
        drop(release);
        thread::sleep(Duration::from_millis(40));
        fixture.manager.poll();
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Greeter
        );
        assert_eq!(fixture.engine.lock().expect("engine").login_count(), 0);
        assert_eq!(fixture.launcher.spawns.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn cancel_during_authentication_never_reaches_credentials_or_the_launcher() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let release = auth.block_finish();
        let entered = auth.finish_entered.clone();
        let mut fixture = Fixture::new(auth);
        fixture.manager.start().expect("start");
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |_| entered.load(Ordering::SeqCst) > 0);
        let job_id = fixture
            .manager
            .attempt
            .as_ref()
            .and_then(|attempt| attempt.binding)
            .expect("attempt binding")
            .job_id;
        fixture.manager.cancel_attempt();
        drop(release);
        thread::sleep(Duration::from_millis(40));
        fixture.manager.poll();
        assert_eq!(fixture.engine.lock().expect("engine").login_count(), 0);
        {
            let engine = fixture.engine.lock().expect("engine");
            let jobs = fixture.manager.committer.jobs();
            assert!(!jobs.lock().expect("jobs").auth_segment_allowed(
                job_id,
                &engine,
                Instant::now()
            ));
        }
        assert_eq!(fixture.manager.active_session(), None);
        assert_eq!(fixture.launcher.spawns.load(Ordering::SeqCst), 0);
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Greeter
        );
    }

    #[test]
    fn late_session_results_for_an_old_job_do_not_touch_the_replacement() {
        let mut fixture = Fixture::new(FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]));
        enter_desktop(&mut fixture);
        let active_before = fixture.manager.active_session();
        let phase_before = fixture.manager.view().phase();
        let old_id = {
            let gens = fixture.manager.committer().gens();
            let now = Instant::now();
            fixture
                .manager
                .committer()
                .jobs()
                .lock()
                .expect("jobs")
                .queue_session(SessionJob {
                    id: 0,
                    login_instance: 99,
                    login_generation: 1,
                    domain: 99,
                    seat: 1,
                    seat_generation: 1,
                    uid: 1000,
                    account: "old".to_string(),
                    gens,
                    prep_started: now,
                    deadline: now + Duration::from_secs(30),
                })
        };
        let terminated = Arc::new(AtomicBool::new(false));
        fixture.manager.apply_start_event(StartEvent::SessionReady {
            job_id: old_id,
            session: Box::new(FakeSession {
                pid: 77,
                exited: Arc::new(AtomicBool::new(false)),
                terminated: terminated.clone(),
            }),
        });
        assert!(terminated.load(Ordering::SeqCst));
        fixture
            .manager
            .apply_start_event(StartEvent::SessionFailed {
                job_id: old_id,
                error: "old job failed".to_string(),
            });
        assert_eq!(fixture.manager.active_session(), active_before);
        assert_eq!(fixture.manager.view().phase(), phase_before);
        let engine = fixture.engine.lock().expect("engine");
        assert_eq!(engine.system().state(), SeatState::Desktop);
        assert_eq!(engine.login_count(), 1);
        assert!(engine.active_producer_for(1));
    }

    #[test]
    fn an_expired_timeout_observation_cannot_kill_a_session_that_reached_desktop() {
        let mut fixture = Fixture::new(FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]));
        let (_conn, producer_id) = enter_preparing(&mut fixture);
        let binding = match fixture.manager.committer().poll_active_session() {
            Some(ActiveWait {
                kind: ActiveKind::Running,
                binding: Some(binding),
            }) => binding,
            _ => panic!("expected a running active session"),
        };
        let mut wrong = binding;
        wrong.authorized_login = None;
        let outcome = fixture.manager.committer.commit_preparation_failed(
            &wrong,
            &mut fixture.manager.view,
            PublicationGate {
                trusted: true,
                settled: true,
            },
        );
        assert!(matches!(outcome, CommitOutcome::Deferred));
        assert_eq!(fixture.manager.active_session(), Some(42));
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Preparing
        );
        {
            let mut engine = fixture.engine.lock().expect("engine");
            engine.system_mut().first_frame_presented(
                seatloom_core::FirstFrameProof::current(true, true, true, true, true),
                RouteFacts {
                    domain: 1,
                    producer_id,
                    authorization_generation: 1,
                },
            );
        }
        fixture
            .manager
            .committer()
            .advance_time(Duration::from_secs(30));
        let outcome = fixture.manager.committer.commit_preparation_failed(
            &binding,
            &mut fixture.manager.view,
            PublicationGate {
                trusted: true,
                settled: true,
            },
        );
        assert!(matches!(outcome, CommitOutcome::Deferred));
        fixture.manager.poll();
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Desktop
        );
        assert_eq!(fixture.manager.active_session(), Some(42));
        assert!(!fixture.launcher.terminated.load(Ordering::SeqCst));
    }

    #[test]
    fn a_first_frame_before_session_ready_still_attaches_the_session() {
        let mut fixture = Fixture::new(FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]));
        fixture.manager.start().expect("start");
        let (release, gate) = channel::<()>();
        let gate = Arc::new(Mutex::new(gate));
        let engine = fixture.engine.clone();
        fixture.set_before_credential(move || {
            {
                let mut guard = engine.lock().expect("engine");
                guard.system_mut().producer_activated(true);
                guard.system_mut().first_frame_presented(
                    seatloom_core::FirstFrameProof::current(true, true, true, true, true),
                    RouteFacts {
                        domain: 1,
                        producer_id: 1,
                        authorization_generation: 1,
                    },
                );
            }
            let _ = gate.lock().expect("gate").recv();
        });
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |fixture| {
            fixture.manager.pending_session.is_some()
                && fixture.engine.lock().expect("engine").system().state() == SeatState::Desktop
        });
        drop(release);
        poll_until(&mut fixture, |fixture| {
            fixture.manager.active_session().is_some()
        });
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Desktop
        );
    }

    #[test]
    fn an_expired_preparation_deadline_refuses_a_producer_frame_before_the_backend() {
        let mut fixture = Fixture::new(FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]));
        let (conn, _producer_id) = enter_preparing(&mut fixture);
        let before = fixture.submissions();
        fixture.clock.advance(30_000_000_000);
        let outcome = fixture.engine.lock().expect("engine").handle(
            conn,
            Inbound {
                message: Message::SubmitBuffer(SubmitBuffer {
                    frame_id: 9,
                    output_id: 1,
                    output_generation: 1,
                    capability_generation: 1,
                    buffer_id: 1,
                    buffer_generation: 1,
                    content_revision: 1,
                    damage: Vec::new(),
                    desired_present_time_ns: None,
                    acquire_fence_slot: 0,
                    color_space: None,
                    transfer_function: None,
                    transform: None,
                    host_generation: None,
                    launch_id: None,
                    window: None,
                    view: None,
                    host_hit_revision: None,
                }),
                request_id: 9,
                generation: 0,
                fds: Vec::new(),
            },
        );
        let detail = outcome
            .out
            .iter()
            .find_map(|wire| match &wire.message {
                Message::Error(err) => err.detail.clone(),
                _ => None,
            })
            .unwrap_or_default();
        assert!(detail.contains("preparation deadline expired"), "{detail}");
        assert_eq!(fixture.submissions(), before);
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Preparing
        );
    }

    #[test]
    fn a_forced_seal_before_the_first_start_call_makes_the_auth_call_zero() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let starts = auth.starts.clone();
        let mut fixture = Fixture::new(auth);
        fixture.manager.start().expect("start");
        let gate = fixture.manager.gate();
        fixture.manager.set_before_start(move || gate.force_seal());
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |fixture| {
            fixture.manager.view().notice() == GreeterNotice::LoginUnavailable
        });
        assert_login_unavailable_form(&fixture);
        assert_eq!(starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.launcher.spawns.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_forced_seal_in_the_hook_makes_the_session_spawn_zero() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let starts = auth.starts.clone();
        let mut fixture = Fixture::new(auth);
        fixture.manager.start().expect("start");
        let calls = Arc::new(AtomicUsize::new(0));
        let gate = fixture.manager.gate();
        fixture.manager.set_before_start(move || {
            if calls.fetch_add(1, Ordering::SeqCst) == 1 {
                gate.force_seal();
            }
        });
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |fixture| {
            fixture.manager.view().phase() == GreeterPhase::Failed
        });
        assert_eq!(starts.load(Ordering::SeqCst), 1);
        assert_eq!(fixture.launcher.spawns.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.engine.lock().expect("engine").login_count(), 0);
    }

    #[test]
    fn an_authority_loss_between_pam_segments_prevents_the_session_open() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let release_creds = auth.block_credentials();
        let release_between = auth.block_between_segments();
        let creds_entered = auth.credential_entered.clone();
        let between_entered = auth.between_entered.clone();
        let session_effects = auth.session_effects.clone();
        let starts = auth.starts.clone();
        let mut fixture = Fixture::new(auth);
        fixture.manager.start().expect("start");
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |_| creds_entered.load(Ordering::SeqCst) > 0);
        let jobs = fixture.manager.committer().jobs();
        let gate = fixture.manager.committer().gate();
        let segments = fixture.manager.committer().segments();
        let outputs = fixture.manager.committer().outputs().to_vec();
        let engine = fixture.engine.clone();
        let authority = fixture.manager.authority();
        let sealed = Arc::new(AtomicBool::new(false));
        let sealed_flag = sealed.clone();
        let handle = thread::spawn(move || {
            let mut committer =
                SeatEffectCommitter::new(engine, outputs, jobs, gate, segments, authority);
            let outcome = committer.commit_authority(AuthorityKind::GpuReset);
            sealed_flag.store(
                matches!(outcome, CommitOutcome::Committed(())),
                Ordering::SeqCst,
            );
        });
        // The credential effect holds the segment gate, so authority loss cannot
        // land between the permit check and the PAM effect.
        thread::sleep(Duration::from_millis(40));
        assert!(!sealed.load(Ordering::SeqCst));
        drop(release_creds);
        poll_until(&mut fixture, |_| between_entered.load(Ordering::SeqCst) > 0);
        handle.join().expect("authority-loss thread");
        assert!(sealed.load(Ordering::SeqCst));
        drop(release_between);
        thread::sleep(Duration::from_millis(40));
        fixture.manager.poll();
        assert_eq!(starts.load(Ordering::SeqCst), 1);
        assert_eq!(session_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.engine.lock().expect("engine").login_count(), 0);
        assert_eq!(fixture.manager.active_session(), None);
    }

    #[test]
    fn submission_expires_at_commit_with_idle_lock_recovers_on_a_fresh_challenge() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        fixture.manager.start().expect("start");
        let first = fixture.manager.view().challenge().expect("challenge");
        let engine_first = fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .trusted_challenge();
        let fired = Arc::new(AtomicBool::new(false));
        let hook_fired = fired.clone();
        fixture
            .manager
            .committer()
            .set_before_begin_auth_commit(move |offset| {
                if !hook_fired.swap(true, Ordering::SeqCst) {
                    *offset += Duration::from_secs(10);
                }
            });
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |_| fired.load(Ordering::SeqCst));
        assert_login_unavailable_form(&fixture);
        assert_ne!(
            fixture.manager.view().challenge(),
            Some(first),
            "expiry before a challenge is issued must recover on a fresh challenge"
        );
        assert_ne!(
            fixture
                .engine
                .lock()
                .expect("engine")
                .system()
                .trusted_challenge(),
            engine_first
        );
        assert!(fixture.manager.attempt.is_none());
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn submission_lock_wait_crossing_the_original_deadline_expires_without_waiting_for_holder() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        fixture.manager.config.login_accept_timeout = Duration::from_millis(100);
        fixture.manager.start().expect("start");
        let first = fixture.manager.view().challenge().expect("challenge");
        let engine_first = fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .trusted_challenge();
        let (acquired_tx, acquired_rx) = channel();
        let acquired_rx = Arc::new(Mutex::new(Some(acquired_rx)));
        let (release_tx, release_rx) = channel::<()>();
        let release_rx = Arc::new(Mutex::new(Some(release_rx)));
        let holder_handle = Arc::new(Mutex::new(None::<thread::JoinHandle<()>>));
        let holder_released = Arc::new(AtomicBool::new(false));
        let fired = Arc::new(AtomicBool::new(false));
        let hook_engine = fixture.engine.clone();
        let hook_acquired = acquired_rx.clone();
        let hook_handle = holder_handle.clone();
        let hook_released = holder_released.clone();
        let hook_fired = fired.clone();
        fixture
            .manager
            .committer()
            .set_before_begin_auth_commit(move |_| {
                if !hook_fired.swap(true, Ordering::SeqCst) {
                    let engine = hook_engine.clone();
                    let tx = acquired_tx.clone();
                    let released = hook_released.clone();
                    let release_rx = release_rx.clone();
                    let handle = thread::spawn(move || {
                        let _guard = engine.lock().expect("engine held by hook");
                        let _ = tx.send(());
                        let rx = release_rx
                            .lock()
                            .expect("release receiver")
                            .take()
                            .expect("release receiver present");
                        let _ = rx.recv();
                        released.store(true, Ordering::SeqCst);
                    });
                    *hook_handle.lock().expect("holder handle") = Some(handle);
                    hook_acquired
                        .lock()
                        .expect("acquired receiver")
                        .take()
                        .expect("acquired receiver present")
                        .recv_timeout(Duration::from_secs(2))
                        .expect("holder acquired the Engine lock");
                }
            });
        fixture.type_text("alice");
        fixture.press(28);
        fixture.type_text("hunter2");
        let challenge = fixture.manager.view().challenge().expect("challenge");
        let submitted_at = Instant::now();
        fixture.manager.handle_event(&TrustedInputEvent {
            challenge_id: challenge.id,
            challenge_generation: challenge.generation,
            device_id: 1,
            kind: "key".to_string(),
            code: 28,
            pressed: true,
            x: 0,
            y: 0,
            contact_id: 0,
            phase: "none".to_string(),
        });
        poll_until(&mut fixture, |_| fired.load(Ordering::SeqCst));
        let elapsed = submitted_at.elapsed();
        assert!(
            elapsed < Duration::from_millis(400),
            "submission waited for the held Engine lock: {elapsed:?}"
        );
        let expired_at = Instant::now();
        poll_until(&mut fixture, |fixture| {
            fixture.manager.attempt.as_ref().is_none_or(|attempt| {
                matches!(
                    attempt.phase,
                    AttemptPhase::Invalidated | AttemptPhase::Settling
                )
            })
        });
        assert!(
            expired_at.elapsed() < Duration::from_millis(400),
            "expiry waited for the held Engine lock: {:?}",
            expired_at.elapsed()
        );
        assert!(!holder_released.load(Ordering::SeqCst));
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Unavailable);
        assert_eq!(fixture.manager.view().account(), "");
        assert_eq!(fixture.manager.view().secret_len(), 0);
        assert_eq!(fixture.manager.view().step(), GreeterStep::Account);
        assert_eq!(
            fixture.manager.view().focus(),
            seatloom_core::GreeterFocus::Account
        );
        assert_eq!(fixture.manager.view().challenge(), None);
        if let Some(attempt) = fixture.manager.attempt.as_ref() {
            assert!(matches!(
                attempt.phase,
                AttemptPhase::Invalidated | AttemptPhase::Settling
            ));
            assert!(attempt.withdraw_job.is_none());
            assert!(attempt.revoke.is_none());
        }
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
        let _ = release_tx.send(());
        let handle = holder_handle.lock().expect("holder handle").take();
        if let Some(handle) = handle {
            handle.join().expect("holder");
        }
        assert!(holder_released.load(Ordering::SeqCst));
        poll_until(&mut fixture, |fixture| fixture.manager.attempt.is_none());
        assert_login_unavailable_form(&fixture);
        assert_ne!(
            fixture.manager.view().challenge(),
            Some(first),
            "expiry before challenge issuance must recover on a fresh challenge"
        );
        assert_ne!(
            fixture
                .engine
                .lock()
                .expect("engine")
                .system()
                .trusted_challenge(),
            engine_first
        );
        assert!(fixture.manager.attempt.is_none());
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn expired_submission_requires_refilled_form_after_trusted_path_recovers() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        let input_available = Arc::new(AtomicBool::new(true));
        let probe = input_available.clone();
        fixture
            .manager
            .set_input_probe(Arc::new(move || probe.load(Ordering::SeqCst)));
        fixture.manager.start().expect("start");
        let fired = Arc::new(AtomicBool::new(false));
        let hook_fired = fired.clone();
        fixture
            .manager
            .committer()
            .set_before_begin_auth_commit(move |offset| {
                if !hook_fired.swap(true, Ordering::SeqCst) {
                    *offset += Duration::from_secs(10);
                }
            });
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |_| fired.load(Ordering::SeqCst));
        assert_login_unavailable_form(&fixture);
        assert!(fixture.manager.attempt.is_none());
        input_available.store(false, Ordering::SeqCst);
        fixture.manager.poll();
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Unavailable);
        assert_eq!(fixture.manager.view().challenge(), None);
        input_available.store(true, Ordering::SeqCst);
        fixture.manager.poll();
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Ready);
        assert_eq!(fixture.manager.view().account(), "");
        assert_eq!(fixture.manager.view().secret_len(), 0);
        assert!(!fixture.manager.view().can_submit());
        assert!(fixture.manager.view().challenge().is_some());
        // Repeating the action without refilling cannot resubmit the expired
        // attempt or reuse its cleared credentials.
        fixture.press(28);
        fixture.manager.poll();
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert!(fixture.manager.attempt.is_none());
        assert_eq!(fixture.manager.view().account(), "");
        assert_eq!(fixture.manager.view().secret_len(), 0);
        // Only a freshly filled active submission starts a new attempt.
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |fixture| {
            fixture.auth.starts.load(Ordering::SeqCst) == 1
        });
        poll_until(&mut fixture, |fixture| {
            fixture.manager.active_session().is_some()
        });
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 1);
        assert_eq!(fixture.launcher.spawns.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn deferred_result_across_deadline_clears_form_and_revokes_challenge_after_release() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let release = auth.block_finish();
        let entered = auth.finish_entered.clone();
        let mut fixture = Fixture::new(auth.clone());
        fixture.manager.start().expect("start");
        let first = fixture.manager.view().challenge().expect("challenge");
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |_| entered.load(Ordering::SeqCst) > 0);
        let binding = fixture
            .manager
            .attempt
            .as_ref()
            .and_then(|attempt| attempt.binding)
            .expect("attempt binding");
        let engine_for_holder = fixture.engine.clone();
        let (acquired_tx, acquired_rx) = channel();
        let (release_tx, release_rx) = channel::<()>();
        let holder = thread::spawn(move || {
            let _guard = engine_for_holder.lock().expect("engine held");
            let _ = acquired_tx.send(());
            let _ = release_rx.recv();
        });
        acquired_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("holder acquired the Engine lock");
        // The result is ready before its deadline but both commit locks are
        // unavailable: the acceptance retains the result instead of blocking.
        fixture.manager.apply_start_event(StartEvent::AuthResult {
            job_id: binding.job_id,
            handle: binding.handle,
            outcome: AuthResultOutcome::Success {
                identity: identity("alice"),
                lease: None,
            },
        });
        let attempt = fixture.manager.attempt.as_ref().expect("attempt");
        assert_eq!(attempt.phase, AttemptPhase::Running);
        assert!(attempt.deferred_result.is_some());
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Authenticating);
        let timeout = fixture.manager.config.login_accept_timeout;
        fixture.manager.committer().advance_time(timeout);
        let expired_at = Instant::now();
        fixture.manager.poll_pending_auth();
        assert!(
            expired_at.elapsed() < Duration::from_millis(150),
            "expiry waited for the held Engine lock: {:?}",
            expired_at.elapsed()
        );
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Unavailable);
        assert_eq!(fixture.manager.view().account(), "");
        assert_eq!(fixture.manager.view().secret_len(), 0);
        assert_eq!(fixture.manager.view().step(), GreeterStep::Account);
        assert_eq!(
            fixture.manager.view().focus(),
            seatloom_core::GreeterFocus::Account
        );
        assert_eq!(fixture.manager.view().challenge(), None);
        let attempt = fixture.manager.attempt.as_ref().expect("attempt");
        assert_eq!(attempt.phase, AttemptPhase::Invalidated);
        assert_eq!(attempt.revoke, Some(binding));
        assert!(attempt.deferred_result.is_none());
        let _ = release_tx.send(());
        holder.join().expect("holder");
        drop(release);
        poll_until(&mut fixture, |fixture| fixture.manager.attempt.is_none());
        assert_login_unavailable_form(&fixture);
        let next = fixture
            .manager
            .view()
            .challenge()
            .expect("fresh challenge after revocation");
        assert_ne!(
            (next.id, next.generation),
            (binding.challenge_id, binding.challenge_generation)
        );
        assert_ne!(
            Some((next.id, next.generation)),
            Some((first.id, first.generation))
        );
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Greeter
        );
        assert_eq!(fixture.engine.lock().expect("engine").login_count(), 0);
        assert_eq!(fixture.manager.active_session(), None);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
        // The worker's late result may only settle its own resources.
        assert_eq!(fixture.engine.lock().expect("engine").login_count(), 0);
        assert_eq!(fixture.manager.active_session(), None);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn result_commit_rechecks_the_original_deadline_after_acceptance_precheck() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let release = auth.block_finish();
        let entered = auth.finish_entered.clone();
        let mut fixture = Fixture::new(auth.clone());
        fixture.manager.start().expect("start");
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |_| entered.load(Ordering::SeqCst) > 0);
        let binding = fixture
            .manager
            .attempt
            .as_ref()
            .and_then(|attempt| attempt.binding)
            .expect("attempt binding");
        let fired = Arc::new(AtomicBool::new(false));
        let hook_fired = fired.clone();
        fixture
            .manager
            .committer()
            .set_before_auth_result_commit(move |offset| {
                if !hook_fired.swap(true, Ordering::SeqCst) {
                    *offset += Duration::from_secs(10);
                }
            });
        fixture.manager.apply_start_event(StartEvent::AuthResult {
            job_id: binding.job_id,
            handle: binding.handle,
            outcome: AuthResultOutcome::Success {
                identity: identity("alice"),
                lease: None,
            },
        });
        assert!(fired.load(Ordering::SeqCst));
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Unavailable);
        drop(release);
        poll_until(&mut fixture, |fixture| fixture.manager.attempt.is_none());
        assert_login_unavailable_form(&fixture);
        let next = fixture
            .manager
            .view()
            .challenge()
            .expect("fresh challenge after revocation");
        assert_ne!(
            (next.id, next.generation),
            (binding.challenge_id, binding.challenge_generation)
        );
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Greeter
        );
        assert_eq!(fixture.engine.lock().expect("engine").login_count(), 0);
        assert_eq!(fixture.manager.active_session(), None);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.engine.lock().expect("engine").login_count(), 0);
        assert_eq!(fixture.manager.active_session(), None);
    }

    #[test]
    fn result_commit_engine_contention_crossing_the_deadline_expires_without_waiting() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let release = auth.block_finish();
        let entered = auth.finish_entered.clone();
        let mut fixture = Fixture::new(auth.clone());
        fixture.manager.start().expect("start");
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |_| entered.load(Ordering::SeqCst) > 0);
        let binding = fixture
            .manager
            .attempt
            .as_ref()
            .and_then(|attempt| attempt.binding)
            .expect("attempt binding");
        let engine_for_holder = fixture.engine.clone();
        let (acquired_tx, acquired_rx) = channel();
        let acquired_rx = Arc::new(Mutex::new(Some(acquired_rx)));
        let (release_tx, release_rx) = channel::<()>();
        let release_rx = Arc::new(Mutex::new(Some(release_rx)));
        let holder_handle = Arc::new(Mutex::new(None::<thread::JoinHandle<()>>));
        let hook_handle = holder_handle.clone();
        let held = Arc::new(AtomicBool::new(false));
        let hook_held = held.clone();
        fixture
            .manager
            .committer()
            .set_before_auth_result_commit(move |_| {
                let engine = engine_for_holder.clone();
                let tx = acquired_tx.clone();
                let still_held = hook_held.clone();
                let release_rx = release_rx.clone();
                let handle = thread::spawn(move || {
                    let _guard = engine.lock().expect("engine held by hook");
                    still_held.store(true, Ordering::SeqCst);
                    let _ = tx.send(());
                    let rx = release_rx
                        .lock()
                        .expect("release receiver")
                        .take()
                        .expect("release receiver present");
                    let _ = rx.recv_timeout(Duration::from_secs(2));
                    still_held.store(false, Ordering::SeqCst);
                });
                *hook_handle.lock().expect("holder handle") = Some(handle);
                acquired_rx
                    .lock()
                    .expect("acquired receiver")
                    .take()
                    .expect("acquired receiver present")
                    .recv_timeout(Duration::from_secs(2))
                    .expect("holder acquired the Engine lock");
            });
        // The result passed the acceptance pre-check before this call, then the
        // final commit's Engine lock is contended: it must retain the result
        // and return without waiting for the holder.
        let commit_at = Instant::now();
        fixture.manager.apply_start_event(StartEvent::AuthResult {
            job_id: binding.job_id,
            handle: binding.handle,
            outcome: AuthResultOutcome::Success {
                identity: identity("alice"),
                lease: None,
            },
        });
        assert!(
            commit_at.elapsed() < Duration::from_millis(800),
            "result commit waited for the held Engine lock: {:?}",
            commit_at.elapsed()
        );
        assert!(held.load(Ordering::SeqCst));
        let attempt = fixture.manager.attempt.as_ref().expect("attempt");
        assert_eq!(attempt.phase, AttemptPhase::Running);
        assert!(attempt.deferred_result.is_some());
        assert_eq!(
            fixture.manager.view().challenge(),
            Some(GreeterChallenge {
                id: binding.challenge_id,
                generation: binding.challenge_generation,
            }),
            "the retained result must not rotate the challenge before expiry"
        );
        // Cross the original deadline while the Engine lock is still held.
        let timeout = fixture.manager.config.login_accept_timeout;
        fixture.manager.committer().advance_time(timeout);
        let expired_at = Instant::now();
        fixture.manager.poll_pending_auth();
        assert!(
            expired_at.elapsed() < Duration::from_millis(800),
            "expiry waited for the held Engine lock: {:?}",
            expired_at.elapsed()
        );
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Unavailable);
        assert_eq!(fixture.manager.view().account(), "");
        assert_eq!(fixture.manager.view().secret_len(), 0);
        assert_eq!(fixture.manager.view().challenge(), None);
        let attempt = fixture.manager.attempt.as_ref().expect("attempt");
        assert_eq!(attempt.phase, AttemptPhase::Invalidated);
        assert!(attempt.deferred_result.is_none());
        assert_eq!(attempt.revoke, Some(binding));
        assert!(held.load(Ordering::SeqCst));
        let _ = release_tx.send(());
        let handle = holder_handle.lock().expect("holder handle").take();
        if let Some(handle) = handle {
            handle.join().expect("holder");
        }
        assert!(!held.load(Ordering::SeqCst));
        drop(release);
        poll_until(&mut fixture, |fixture| fixture.manager.attempt.is_none());
        assert_login_unavailable_form(&fixture);
        let next = fixture
            .manager
            .view()
            .challenge()
            .expect("fresh challenge after revocation");
        assert_ne!(
            (next.id, next.generation),
            (binding.challenge_id, binding.challenge_generation)
        );
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Greeter
        );
        assert_eq!(fixture.engine.lock().expect("engine").login_count(), 0);
        assert_eq!(fixture.manager.active_session(), None);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.engine.lock().expect("engine").login_count(), 0);
        assert_eq!(fixture.manager.active_session(), None);
    }

    #[test]
    fn result_commit_job_registry_contention_crossing_the_deadline_expires_without_waiting() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let release = auth.block_finish();
        let entered = auth.finish_entered.clone();
        let mut fixture = Fixture::new(auth.clone());
        fixture.manager.start().expect("start");
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |_| entered.load(Ordering::SeqCst) > 0);
        let binding = fixture
            .manager
            .attempt
            .as_ref()
            .and_then(|attempt| attempt.binding)
            .expect("attempt binding");
        let jobs = fixture.manager.committer().jobs();
        let (acquired_tx, acquired_rx) = channel();
        let acquired_rx = Arc::new(Mutex::new(Some(acquired_rx)));
        let (release_tx, release_rx) = channel::<()>();
        let release_rx = Arc::new(Mutex::new(Some(release_rx)));
        let holder_handle = Arc::new(Mutex::new(None::<thread::JoinHandle<()>>));
        let hook_handle = holder_handle.clone();
        let held = Arc::new(AtomicBool::new(false));
        let hook_held = held.clone();
        fixture
            .manager
            .committer()
            .set_before_auth_result_commit(move |_| {
                let jobs = jobs.clone();
                let tx = acquired_tx.clone();
                let still_held = hook_held.clone();
                let release_rx = release_rx.clone();
                let handle = thread::spawn(move || {
                    let _guard = jobs.lock().expect("job registry held by hook");
                    still_held.store(true, Ordering::SeqCst);
                    let _ = tx.send(());
                    let rx = release_rx
                        .lock()
                        .expect("release receiver")
                        .take()
                        .expect("release receiver present");
                    let _ = rx.recv_timeout(Duration::from_secs(2));
                    still_held.store(false, Ordering::SeqCst);
                });
                *hook_handle.lock().expect("holder handle") = Some(handle);
                acquired_rx
                    .lock()
                    .expect("acquired receiver")
                    .take()
                    .expect("acquired receiver present")
                    .recv_timeout(Duration::from_secs(2))
                    .expect("holder acquired the job registry lock");
            });
        let commit_at = Instant::now();
        fixture.manager.apply_start_event(StartEvent::AuthResult {
            job_id: binding.job_id,
            handle: binding.handle,
            outcome: AuthResultOutcome::Success {
                identity: identity("alice"),
                lease: None,
            },
        });
        assert!(
            commit_at.elapsed() < Duration::from_millis(800),
            "result commit waited for the held job registry: {:?}",
            commit_at.elapsed()
        );
        assert!(held.load(Ordering::SeqCst));
        let attempt = fixture.manager.attempt.as_ref().expect("attempt");
        assert_eq!(attempt.phase, AttemptPhase::Running);
        assert!(attempt.deferred_result.is_some());
        let timeout = fixture.manager.config.login_accept_timeout;
        fixture.manager.committer().advance_time(timeout);
        let expired_at = Instant::now();
        fixture.manager.poll_pending_auth();
        assert!(
            expired_at.elapsed() < Duration::from_millis(800),
            "expiry waited for the held job registry: {:?}",
            expired_at.elapsed()
        );
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Unavailable);
        assert_eq!(fixture.manager.view().account(), "");
        assert_eq!(fixture.manager.view().secret_len(), 0);
        assert_eq!(fixture.manager.view().challenge(), None);
        assert_eq!(
            fixture
                .engine
                .lock()
                .expect("engine")
                .system()
                .trusted_challenge(),
            Some((binding.challenge_id, binding.challenge_generation)),
            "the original challenge must stay untouched while the job is not withdrawn"
        );
        let attempt = fixture.manager.attempt.as_ref().expect("attempt");
        assert_eq!(attempt.phase, AttemptPhase::Invalidated);
        assert_eq!(attempt.withdraw_job, Some(binding.job_id));
        assert!(held.load(Ordering::SeqCst));
        let _ = release_tx.send(());
        let handle = holder_handle.lock().expect("holder handle").take();
        if let Some(handle) = handle {
            handle.join().expect("holder");
        }
        assert!(!held.load(Ordering::SeqCst));
        fixture.manager.poll();
        // The original job and Engine challenge are withdrawn, but the worker
        // still owns the blocked PAM finish; the form stays closed.
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Unavailable);
        assert_eq!(fixture.manager.view().challenge(), None);
        assert!(fixture.manager.attempt.is_some());
        drop(release);
        poll_until(&mut fixture, |fixture| fixture.manager.attempt.is_none());
        assert_login_unavailable_form(&fixture);
        let next = fixture
            .manager
            .view()
            .challenge()
            .expect("fresh challenge after revocation");
        assert_ne!(
            (next.id, next.generation),
            (binding.challenge_id, binding.challenge_generation)
        );
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Greeter
        );
        assert_eq!(fixture.engine.lock().expect("engine").login_count(), 0);
        assert_eq!(fixture.manager.active_session(), None);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
        assert!(fixture.manager.attempt.is_none());
        thread::sleep(Duration::from_millis(30));
        fixture.manager.poll();
        assert_login_unavailable_form(&fixture);
        assert_eq!(fixture.manager.active_session(), None);
    }

    #[test]
    fn readback_config_failure_at_the_exact_deadline_expires_and_recovers() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        fixture.bind_committer_to_manual_clock();
        let clock_in_source = fixture.clock.clone();
        let timeout = Duration::from_secs(2);
        let timeout_ns = timeout.as_nanos() as u64;
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_in_source = calls.clone();
        let readback_completed = Arc::new(AtomicBool::new(false));
        let readback_flag = readback_completed.clone();
        fixture
            .manager
            .set_submission_config_source(Arc::new(move || {
                let call = calls_in_source.fetch_add(1, Ordering::SeqCst);
                if call == 0 {
                    Some(submission_config("gen-1", timeout))
                } else {
                    let current = clock_in_source.mono_ns();
                    if timeout_ns > current {
                        clock_in_source.advance(timeout_ns - current);
                    }
                    readback_flag.store(true, Ordering::SeqCst);
                    Some(submission_config("gen-2", timeout))
                }
            }));
        fixture
            .manager
            .set_acceptance_probe(Arc::new(|| AcceptanceProbeResult::Pending));
        fixture.manager.start().expect("start");
        let first = fixture.manager.view().challenge().expect("challenge");
        let engine_first = fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .trusted_challenge();
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |fixture| {
            readback_completed.load(Ordering::SeqCst) && fixture.manager.attempt.is_none()
        });
        assert_login_unavailable_form(&fixture);
        assert_ne!(
            fixture.manager.view().challenge(),
            Some(first),
            "the exact deadline must recover on a fresh form challenge"
        );
        assert_ne!(
            fixture
                .engine
                .lock()
                .expect("engine")
                .system()
                .trusted_challenge(),
            engine_first
        );
        assert!(fixture.manager.attempt.is_none());
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn readback_config_failure_is_classified_after_the_original_deadline() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        fixture.bind_committer_to_manual_clock();
        let clock_in_source = fixture.clock.clone();
        let timeout = Duration::from_secs(2);
        let timeout_ns = timeout.as_nanos() as u64;
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_in_source = calls.clone();
        let readback_completed = Arc::new(AtomicBool::new(false));
        let readback_flag = readback_completed.clone();
        fixture
            .manager
            .set_submission_config_source(Arc::new(move || {
                let call = calls_in_source.fetch_add(1, Ordering::SeqCst);
                if call == 0 {
                    Some(submission_config("gen-1", timeout))
                } else {
                    let current = clock_in_source.mono_ns();
                    clock_in_source.advance(timeout_ns + 1_000_000 - current);
                    readback_flag.store(true, Ordering::SeqCst);
                    Some(submission_config("gen-2", timeout))
                }
            }));
        fixture
            .manager
            .set_acceptance_probe(Arc::new(|| AcceptanceProbeResult::Pending));
        fixture.manager.start().expect("start");
        let first = fixture.manager.view().challenge().expect("challenge");
        let engine_first = fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .trusted_challenge();
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |fixture| {
            readback_completed.load(Ordering::SeqCst) && fixture.manager.attempt.is_none()
        });
        assert_login_unavailable_form(&fixture);
        assert_ne!(
            fixture.manager.view().challenge(),
            Some(first),
            "the readback cross of the deadline must recover on a fresh form challenge"
        );
        assert_ne!(
            fixture
                .engine
                .lock()
                .expect("engine")
                .system()
                .trusted_challenge(),
            engine_first
        );
        assert!(fixture.manager.attempt.is_none());
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);

        // The same config mismatch before the deadline takes the rejection
        // path and rotates the challenge so the failed form cannot be reused.
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        fixture.bind_committer_to_manual_clock();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_in_source = calls.clone();
        fixture
            .manager
            .set_submission_config_source(Arc::new(move || {
                let call = calls_in_source.fetch_add(1, Ordering::SeqCst);
                if call == 0 {
                    Some(submission_config("gen-1", Duration::from_secs(5)))
                } else {
                    Some(submission_config("gen-2", Duration::from_secs(5)))
                }
            }));
        fixture
            .manager
            .set_acceptance_probe(Arc::new(|| AcceptanceProbeResult::Pending));
        fixture.manager.start().expect("start");
        let first = fixture.manager.view().challenge().expect("challenge");
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |fixture| fixture.manager.attempt.is_none());
        assert_login_unavailable_form(&fixture);
        let next = fixture.manager.view().challenge().expect("fresh challenge");
        assert_ne!((next.id, next.generation), (first.id, first.generation));
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn dropping_display_manager_before_the_result_still_closes_on_the_original_worker_once() {
        let close_timed_out = Arc::new(AtomicBool::new(false));
        let close_count = Arc::new(AtomicUsize::new(0));
        let on_auth_worker = Arc::new(AtomicBool::new(false));
        let (entered_tx, entered_rx) = channel();
        let (finished_tx, finished_rx) = channel();
        let (resource, close_gate) = blocking_cleanup_resource_with_completion(
            close_count.clone(),
            close_timed_out.clone(),
            Some(entered_tx),
            Some(finished_tx),
            Some(on_auth_worker.clone()),
        );
        let cleanup = TestCleanupExecutor::new();
        cleanup.stage(resource);
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let release = auth.block_credentials();
        let credential_entered = auth.credential_entered.clone();
        let mut fixture = Fixture::with_cleanup(auth.clone(), true, cleanup);
        fixture.manager.start().expect("start");
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |_| {
            credential_entered.load(Ordering::SeqCst) > 0
        });

        let drop_started = Instant::now();
        drop(fixture);
        assert!(
            drop_started.elapsed() < Duration::from_millis(2000),
            "dropping the display manager waited for the in-flight worker: {:?}",
            drop_started.elapsed()
        );
        assert_eq!(close_count.load(Ordering::SeqCst), 0);

        drop(release);
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("the original Starter worker must enter close after the result is dropped");
        assert_eq!(close_count.load(Ordering::SeqCst), 1);
        assert!(on_auth_worker.load(Ordering::SeqCst));
        assert!(!close_timed_out.load(Ordering::SeqCst));

        {
            let (lock, cv) = &*close_gate;
            *lock.lock().expect("close observation lock") = true;
            cv.notify_all();
        }
        finished_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("the original Starter worker must finish close");
        assert!(!close_timed_out.load(Ordering::SeqCst));
        assert_eq!(close_count.load(Ordering::SeqCst), 1);
        thread::sleep(Duration::from_millis(20));
        assert_eq!(close_count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn dropping_display_manager_with_a_late_result_for_an_invalidated_attempt_closes_once() {
        let close_timed_out = Arc::new(AtomicBool::new(false));
        let close_count = Arc::new(AtomicUsize::new(0));
        let on_auth_worker = Arc::new(AtomicBool::new(false));
        let (entered_tx, entered_rx) = channel();
        let (finished_tx, finished_rx) = channel();
        let (resource, close_gate) = blocking_cleanup_resource_with_completion(
            close_count.clone(),
            close_timed_out.clone(),
            Some(entered_tx),
            Some(finished_tx),
            Some(on_auth_worker.clone()),
        );
        let cleanup = TestCleanupExecutor::new();
        cleanup.stage(resource);
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let release = auth.block_finish();
        let finish_entered = auth.finish_entered.clone();
        let session_effects = auth.session_effects.clone();
        let mut fixture = Fixture::with_cleanup(auth.clone(), true, cleanup.clone());
        fixture.bind_committer_to_manual_clock();
        fixture.manager.start().expect("start");
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |_| finish_entered.load(Ordering::SeqCst) > 0);
        // Let the real worker produce its late success, but do not let the
        // display manager accept it for the still-running attempt. Holding
        // the Engine lock keeps the arrived result deferred on the owner
        // until the original deadline expires it.
        drop(release);
        let wait_deadline = Instant::now() + Duration::from_secs(2);
        while session_effects.load(Ordering::SeqCst) == 0 {
            assert!(
                Instant::now() < wait_deadline,
                "the real Starter worker did not produce the late success"
            );
            thread::sleep(Duration::from_millis(5));
        }
        let engine_handle = fixture.engine.clone();
        let engine_guard = engine_handle.lock().expect("engine lock");
        let wait_deadline = Instant::now() + Duration::from_secs(2);
        while !fixture
            .manager
            .attempt
            .as_ref()
            .is_some_and(|attempt| attempt.deferred_result.is_some())
        {
            assert!(
                Instant::now() < wait_deadline,
                "the arrived result was not retained on the original attempt"
            );
            fixture.manager.poll();
            thread::sleep(Duration::from_millis(5));
        }
        drop(engine_guard);

        let timeout = fixture.manager.config.login_accept_timeout;
        fixture.clock.advance(timeout.as_nanos() as u64);
        fixture.manager.poll();
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Unavailable);
        assert_eq!(fixture.manager.view().challenge(), None);
        let attempt = fixture.manager.attempt.as_ref().expect("owner retained");
        assert_eq!(attempt.phase, AttemptPhase::Settling);

        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("the invalidated owner's lease must enter close on the original worker");
        assert_eq!(close_count.load(Ordering::SeqCst), 1);
        assert!(on_auth_worker.load(Ordering::SeqCst));
        assert!(cleanup
            .state
            .lock()
            .expect("cleanup state")
            .staged
            .is_empty());

        let drop_started = Instant::now();
        drop(fixture);
        assert!(
            drop_started.elapsed() < Duration::from_millis(2000),
            "dropping the display manager waited for the blocked close: {:?}",
            drop_started.elapsed()
        );
        assert_eq!(close_count.load(Ordering::SeqCst), 1);
        assert!(!close_timed_out.load(Ordering::SeqCst));

        {
            let (lock, cv) = &*close_gate;
            *lock.lock().expect("close observation lock") = true;
            cv.notify_all();
        }
        finished_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("the original Starter worker must finish close");
        assert!(!close_timed_out.load(Ordering::SeqCst));
        assert_eq!(close_count.load(Ordering::SeqCst), 1);
        thread::sleep(Duration::from_millis(20));
        assert_eq!(close_count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn late_success_after_expiry_waits_for_owned_single_cleanup_before_reopening() {
        let close_timed_out = Arc::new(AtomicBool::new(false));
        let close_count = Arc::new(AtomicUsize::new(0));
        let on_auth_worker = Arc::new(AtomicBool::new(false));
        let (entered_tx, entered_rx) = channel();
        let (resource, close_gate) = blocking_cleanup_resource(
            close_count.clone(),
            close_timed_out.clone(),
            Some(entered_tx),
            Some(on_auth_worker.clone()),
        );
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let release_credentials = auth.block_credentials();
        let credential_entered = auth.credential_entered.clone();
        let mut fixture = Fixture::new(auth.clone());
        fixture.cleanup.stage(resource);
        fixture.bind_committer_to_manual_clock();
        fixture.manager.start().expect("start");
        let first = fixture.manager.view().challenge().expect("challenge");
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |_| {
            credential_entered.load(Ordering::SeqCst) > 0
        });
        let job_id = fixture
            .manager
            .attempt
            .as_ref()
            .and_then(|attempt| attempt.binding)
            .expect("attempt binding")
            .job_id;
        let engine_challenge = fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .trusted_challenge();

        // The job registry is held at the expiry instant: the form clears and
        // the owner becomes invalidated, but the original job cannot be
        // withdrawn yet so the worker is still allowed to produce a result.
        let jobs = fixture.manager.committer().jobs();
        let jobs_guard = jobs.lock().expect("jobs held");
        let timeout = fixture.manager.config.login_accept_timeout;
        fixture.clock.advance(timeout.as_nanos() as u64);
        let expired_at = Instant::now();
        fixture.manager.poll();
        assert!(
            expired_at.elapsed() < Duration::from_millis(2000),
            "expiry waited for the held job registry: {:?}",
            expired_at.elapsed()
        );
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Unavailable);
        assert_eq!(fixture.manager.view().account(), "");
        assert_eq!(fixture.manager.view().secret_len(), 0);
        assert_eq!(fixture.manager.view().step(), GreeterStep::Account);
        assert_eq!(fixture.manager.view().focus(), GreeterFocus::Account);
        assert_eq!(fixture.manager.view().challenge(), None);
        assert!(!fixture.manager.view().can_submit());
        let attempt = fixture.manager.attempt.as_ref().expect("owner retained");
        assert_eq!(attempt.phase, AttemptPhase::Invalidated);
        assert_eq!(attempt.job_id(), Some(job_id));
        assert_eq!(attempt.withdraw_job, Some(job_id));
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 1);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.engine.lock().expect("engine").login_count(), 0);
        assert_eq!(fixture.manager.active_session(), None);
        assert_eq!(fixture.launcher.spawns.load(Ordering::SeqCst), 0);
        drop(jobs_guard);

        // Release the real Starter worker after expiry: its late success
        // arrives through the normal result channel carrying the staged
        // session resource.
        drop(release_credentials);
        let wait_deadline = Instant::now() + Duration::from_secs(2);
        while !(fixture.auth.session_effects.load(Ordering::SeqCst) == 1
            && fixture
                .cleanup
                .state
                .lock()
                .expect("cleanup state")
                .staged
                .is_empty())
        {
            assert!(
                Instant::now() < wait_deadline,
                "the real Starter worker did not produce the late success"
            );
            thread::sleep(Duration::from_millis(5));
        }
        poll_until(&mut fixture, |fixture| {
            fixture
                .manager
                .attempt
                .as_ref()
                .is_some_and(|attempt| !attempt.worker_pending)
        });
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("the executor must enter the blocked close");
        assert_eq!(close_count.load(Ordering::SeqCst), 1);
        assert!(on_auth_worker.load(Ordering::SeqCst));
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Unavailable);
        assert_eq!(fixture.manager.view().account(), "");
        assert_eq!(fixture.manager.view().secret_len(), 0);
        assert_eq!(fixture.manager.view().challenge(), None);
        assert!(!fixture.manager.view().can_submit());
        let attempt = fixture.manager.attempt.as_ref().expect("owner waiting");
        assert_eq!(attempt.phase, AttemptPhase::Settling);
        assert!(!attempt.worker_pending);
        assert!(attempt.withdraw_job.is_none());
        assert!(attempt.revoke.is_none());
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Greeter
        );
        assert_ne!(
            fixture
                .engine
                .lock()
                .expect("engine")
                .system()
                .trusted_challenge(),
            engine_challenge,
            "the exact challenge obtained by the attempt must be replaced"
        );
        assert_eq!(fixture.engine.lock().expect("engine").login_count(), 0);
        assert_eq!(fixture.manager.active_session(), None);
        assert_eq!(fixture.launcher.spawns.load(Ordering::SeqCst), 0);
        assert!(fixture
            .manager
            .committer()
            .jobs()
            .lock()
            .expect("jobs")
            .is_empty());
        let starts_before = fixture.auth.starts.load(Ordering::SeqCst);
        fixture.press(28);
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), starts_before);

        {
            let (lock, cv) = &*close_gate;
            *lock.lock().expect("close observation lock") = true;
            cv.notify_all();
        }
        poll_until(&mut fixture, |fixture| fixture.manager.attempt.is_none());
        assert!(!close_timed_out.load(Ordering::SeqCst));
        assert_eq!(close_count.load(Ordering::SeqCst), 1);
        assert_login_unavailable_form(&fixture);
        let next = fixture.manager.view().challenge().expect("fresh challenge");
        assert_ne!((next.id, next.generation), (first.id, first.generation));
        assert_eq!(fixture.engine.lock().expect("engine").login_count(), 0);
        assert_eq!(fixture.manager.active_session(), None);
        assert_eq!(fixture.launcher.spawns.load(Ordering::SeqCst), 0);
        assert!(fixture
            .manager
            .committer()
            .jobs()
            .lock()
            .expect("jobs")
            .is_empty());
        fixture.manager.poll();
        assert_eq!(close_count.load(Ordering::SeqCst), 1);
        drop(fixture);
        assert_eq!(close_count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn unhealthy_cleanup_executor_never_opens_a_submittable_form() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let cleanup = TestCleanupExecutor::unhealthy();
        let mut fixture = Fixture::with_cleanup(auth.clone(), true, cleanup);
        fixture.manager.start().expect("start");
        assert!(!fixture.cleanup.is_healthy());
        let view = fixture.manager.view();
        assert_eq!(view.phase(), GreeterPhase::Unavailable);
        assert_eq!(view.account(), "");
        assert_eq!(view.secret_len(), 0);
        assert_eq!(view.challenge(), None);
        assert!(!view.can_submit());
        fixture.manager.begin_authentication();
        fixture.press(28);
        assert!(fixture.manager.attempt.is_none());
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
        assert!(fixture
            .manager
            .committer()
            .jobs()
            .lock()
            .expect("jobs")
            .is_empty());
        assert_ne!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Greeter
        );
    }

    #[test]
    fn a_stale_binding_never_revokes_an_external_challenge() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        let accept = Arc::new(AtomicBool::new(false));
        let accept_probe = accept.clone();
        fixture.manager.set_acceptance_probe(Arc::new(move || {
            if accept_probe.load(Ordering::SeqCst) {
                AcceptanceProbeResult::Accepted
            } else {
                AcceptanceProbeResult::Pending
            }
        }));
        fixture.manager.start().expect("start");
        submit_credentials(&mut fixture, "alice");
        assert!(fixture.manager.attempt.is_some());
        assert_eq!(fixture.manager.view().secret_len(), 7);

        // An external actor advances the Engine to its own authenticating
        // challenge before this attempt's final gate.
        let external = {
            let mut engine = fixture.engine.lock().expect("engine");
            engine.system_mut().auth_started();
            engine
                .system()
                .trusted_challenge()
                .expect("external challenge")
        };
        accept.store(true, Ordering::SeqCst);
        poll_until(&mut fixture, |fixture| fixture.manager.attempt.is_none());

        assert_eq!(
            fixture
                .engine
                .lock()
                .expect("engine")
                .system()
                .trusted_challenge(),
            Some(external),
            "the external Engine challenge must stay untouched"
        );
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Authenticating
        );
        assert_eq!(fixture.engine.lock().expect("engine").login_count(), 0);
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
        assert!(fixture
            .manager
            .committer()
            .jobs()
            .lock()
            .expect("jobs")
            .is_empty());
        assert_eq!(fixture.manager.active_session(), None);
        assert_eq!(fixture.launcher.spawns.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Unavailable);
        assert_eq!(fixture.manager.view().account(), "");
        assert_eq!(fixture.manager.view().secret_len(), 0);
        assert_eq!(fixture.manager.view().step(), GreeterStep::Account);
        assert_eq!(fixture.manager.view().focus(), GreeterFocus::Account);
        assert_eq!(fixture.manager.view().challenge(), None);
        assert!(!fixture.manager.view().can_submit());
        assert!(fixture.manager.attempt.is_none());
        let trace = fixture.engine.lock().expect("engine").trace_json();
        assert!(!trace.contains("hunter2") && !trace.contains("alice"));
    }

    #[derive(Clone, Copy, Debug)]
    enum PostReadbackMutation {
        Challenge,
        Cancel,
        Config,
        Latch,
    }

    #[test]
    fn commit_begin_auth_final_gate_rejects_post_readback_changes() {
        for mutation in [
            PostReadbackMutation::Challenge,
            PostReadbackMutation::Cancel,
            PostReadbackMutation::Config,
            PostReadbackMutation::Latch,
        ] {
            let auth = FakeAuth::new(vec![AuthDecision::Success {
                identity: identity("alice"),
                session: None,
            }]);
            let mut fixture = Fixture::new(auth.clone());
            let live = Arc::new(Mutex::new(Some(submission_config(
                "gen-1",
                Duration::from_secs(5),
            ))));
            let source_live = live.clone();
            fixture
                .manager
                .set_submission_config_source(Arc::new(move || {
                    source_live.lock().expect("submission config").clone()
                }));
            fixture.manager.start().expect("start");
            let first_view = fixture.manager.view().challenge().expect("view challenge");
            let first_engine = fixture
                .engine
                .lock()
                .expect("engine")
                .system()
                .trusted_challenge()
                .expect("engine challenge");
            let gate_for_hook = fixture.manager.gate();
            let live_for_hook = live.clone();
            let authority_for_hook = fixture.manager.authority();
            let handle_for_hook = Arc::new(Mutex::new(None::<AttemptHandle>));
            let handle_in_hook = handle_for_hook.clone();
            fixture
                .manager
                .committer()
                .set_before_begin_auth_final_gate(move |view, engine| match mutation {
                    PostReadbackMutation::Challenge => {
                        let current = view.challenge().expect("current challenge");
                        view.set_challenge(Some(GreeterChallenge {
                            id: current.id.wrapping_add(1),
                            generation: current.generation.wrapping_add(1),
                        }));
                    }
                    PostReadbackMutation::Cancel => {
                        let _ = view.cancel();
                    }
                    PostReadbackMutation::Config => {
                        *live_for_hook.lock().expect("submission config") =
                            Some(submission_config("gen-2", Duration::from_secs(5)));
                        let handle = handle_in_hook
                            .lock()
                            .expect("attempt handle")
                            .expect("attempt handle recorded before commit");
                        let wait_deadline = Instant::now() + Duration::from_secs(2);
                        while !authority_for_hook.is_revoked(handle) {
                            assert!(
                                Instant::now() < wait_deadline,
                                "the async readback never reported the config swap"
                            );
                            thread::sleep(Duration::from_millis(1));
                        }
                    }
                    PostReadbackMutation::Latch => {
                        gate_for_hook.seal_effect_latch();
                        let _ = engine.system().state();
                    }
                });
            submit_credentials(&mut fixture, "alice");
            *handle_for_hook.lock().expect("attempt handle") = fixture
                .manager
                .attempt
                .as_ref()
                .map(|attempt| attempt.handle);
            poll_until(&mut fixture, |fixture| fixture.manager.attempt.is_none());

            assert_eq!(
                fixture.auth.starts.load(Ordering::SeqCst),
                0,
                "{mutation:?} must not reach PAM"
            );
            if matches!(mutation, PostReadbackMutation::Config) {
                assert_login_unavailable_form(&fixture);
                assert_ne!(
                    fixture
                        .engine
                        .lock()
                        .expect("engine")
                        .system()
                        .trusted_challenge(),
                    Some(first_engine),
                    "a post-readback config generation change must recover on a fresh Engine challenge"
                );
                assert_ne!(
                    fixture.manager.view().challenge(),
                    Some(first_view),
                    "a post-readback config generation change must recover on a fresh form challenge"
                );
            } else {
                assert_eq!(
                    fixture
                        .engine
                        .lock()
                        .expect("engine")
                        .system()
                        .trusted_challenge(),
                    Some(first_engine),
                    "{mutation:?} must not issue a new Engine challenge"
                );
            }
            assert!(
                fixture
                    .manager
                    .committer()
                    .jobs()
                    .lock()
                    .expect("jobs")
                    .is_empty(),
                "{mutation:?} must not queue a PAM job"
            );
            assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
            assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
            assert_eq!(fixture.launcher.spawns.load(Ordering::SeqCst), 0);
            assert_eq!(fixture.engine.lock().expect("engine").login_count(), 0);
            assert!(fixture.manager.attempt.is_none());
            if matches!(mutation, PostReadbackMutation::Latch) {
                assert_eq!(fixture.manager.view().phase(), GreeterPhase::Unavailable);
                assert_eq!(fixture.manager.view().challenge(), None);
            } else if !matches!(mutation, PostReadbackMutation::Config) {
                assert_login_unavailable_form(&fixture);
                assert_eq!(
                    fixture.manager.view().challenge(),
                    Some(first_view),
                    "{mutation:?} must leave the original form challenge unchanged"
                );
            }
        }
    }

    #[test]
    fn commit_begin_auth_ignores_a_frozen_account_rewrite() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        fixture.manager.start().expect("start");
        let observed = Arc::new(Mutex::new(None::<String>));
        let observed_in_hook = observed.clone();
        fixture
            .manager
            .committer()
            .set_before_begin_auth_final_gate(move |view, _| {
                view.set_account("bob");
                *observed_in_hook.lock().expect("observed account") = Some(view.account());
            });
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |fixture| {
            fixture.auth.starts.load(Ordering::SeqCst) == 1
        });
        assert_eq!(
            *observed.lock().expect("observed account"),
            Some("alice".to_string()),
            "the frozen account must refuse a rewrite while a submission is in flight"
        );
        assert_eq!(
            fixture.auth.seen.lock().expect("seen").clone(),
            vec!["alice".to_string()],
            "PAM must receive the frozen account, never the refused rewrite"
        );
        assert_eq!(
            fixture
                .auth
                .seen_secret_lens
                .lock()
                .expect("seen secret lengths")
                .clone(),
            vec!["hunter2".len()]
        );
    }

    #[test]
    fn commit_begin_auth_starts_pam_when_binding_is_unchanged() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        fixture.manager.start().expect("start");
        fixture
            .manager
            .committer()
            .set_before_begin_auth_final_gate(|_, _| {});
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |fixture| {
            fixture.manager.view().phase() == GreeterPhase::Preparing
        });
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 1);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 1);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn readback_config_failure_checks_deadline_at_the_controlled_return_point() {
        let timeout = Duration::from_secs(5);
        let timeout_ns = timeout.as_nanos() as u64;
        for (label, target_ns, _expires) in [
            ("before", timeout_ns - 1_000_000, false),
            ("equal", timeout_ns, true),
            ("after", timeout_ns + 1_000_000, true),
        ] {
            let auth = FakeAuth::new(vec![AuthDecision::Success {
                identity: identity("alice"),
                session: None,
            }]);
            let mut fixture = Fixture::new(auth.clone());
            fixture.bind_committer_to_manual_clock();
            let clock_in_source = fixture.clock.clone();
            let calls = Arc::new(AtomicUsize::new(0));
            let calls_in_source = calls.clone();
            let readback_completed = Arc::new(AtomicBool::new(false));
            let readback_flag = readback_completed.clone();
            fixture
                .manager
                .set_submission_config_source(Arc::new(move || {
                    let call = calls_in_source.fetch_add(1, Ordering::SeqCst);
                    if call == 0 {
                        Some(submission_config("gen-1", timeout))
                    } else {
                        let current = clock_in_source.mono_ns();
                        if target_ns > current {
                            clock_in_source.advance(target_ns - current);
                        }
                        readback_flag.store(true, Ordering::SeqCst);
                        Some(submission_config("gen-2", timeout))
                    }
                }));
            fixture
                .manager
                .set_acceptance_probe(Arc::new(|| AcceptanceProbeResult::Pending));
            fixture.manager.start().expect("start");
            let first = fixture.manager.view().challenge().expect("challenge");
            let engine_first = fixture
                .engine
                .lock()
                .expect("engine")
                .system()
                .trusted_challenge();
            submit_credentials(&mut fixture, "alice");
            assert!(!readback_completed.load(Ordering::SeqCst));
            poll_until(&mut fixture, |fixture| {
                readback_completed.load(Ordering::SeqCst) && fixture.manager.attempt.is_none()
            });

            assert!(
                readback_completed.load(Ordering::SeqCst),
                "{label}: the controlled config readback must have returned"
            );
            assert_login_unavailable_form(&fixture);
            let next = fixture.manager.view().challenge().expect("fresh challenge");
            assert_ne!(
                (next.id, next.generation),
                (first.id, first.generation),
                "{label}: recovery must rotate the form challenge"
            );
            assert_ne!(
                fixture
                    .engine
                    .lock()
                    .expect("engine")
                    .system()
                    .trusted_challenge(),
                engine_first,
                "{label}: recovery must rotate the Engine challenge"
            );
            assert!(fixture.manager.attempt.is_none());
            assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
            assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
            assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
        }
    }

    #[test]
    fn readback_deadline_expiry_clears_the_form_without_waiting_for_the_engine_lock() {
        let timeout = Duration::from_secs(5);
        let timeout_ns = timeout.as_nanos() as u64;
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        fixture.bind_committer_to_manual_clock();
        let clock_in_source = fixture.clock.clone();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_in_source = calls.clone();
        let readback_completed = Arc::new(AtomicBool::new(false));
        let readback_flag = readback_completed.clone();
        fixture
            .manager
            .set_submission_config_source(Arc::new(move || {
                let call = calls_in_source.fetch_add(1, Ordering::SeqCst);
                if call == 0 {
                    Some(submission_config("gen-1", timeout))
                } else {
                    let current = clock_in_source.mono_ns();
                    if timeout_ns > current {
                        clock_in_source.advance(timeout_ns - current);
                    }
                    readback_flag.store(true, Ordering::SeqCst);
                    Some(submission_config("gen-2", timeout))
                }
            }));
        fixture
            .manager
            .set_acceptance_probe(Arc::new(|| AcceptanceProbeResult::Pending));
        fixture.manager.start().expect("start");
        let first = fixture.manager.view().challenge().expect("challenge");
        let engine_first = fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .trusted_challenge();

        let engine_for_holder = fixture.engine.clone();
        let (acquired_tx, acquired_rx) = channel();
        let (release_tx, release_rx) = channel::<()>();
        let holder_released = Arc::new(AtomicBool::new(false));
        let released_flag = holder_released.clone();
        let holder = thread::spawn(move || {
            let _guard = engine_for_holder.lock().expect("engine held");
            let _ = acquired_tx.send(());
            if release_rx.recv_timeout(Duration::from_secs(5)).is_ok() {
                released_flag.store(true, Ordering::SeqCst);
            }
        });
        acquired_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("holder acquired the Engine lock");
        submit_credentials(&mut fixture, "alice");
        let wait_deadline = Instant::now() + Duration::from_secs(2);
        while !readback_completed.load(Ordering::SeqCst) {
            assert!(
                Instant::now() < wait_deadline,
                "the controlled config readback did not return"
            );
            thread::sleep(Duration::from_millis(1));
        }
        let poll_started = Instant::now();
        fixture.manager.poll();
        let elapsed = poll_started.elapsed();

        assert!(readback_completed.load(Ordering::SeqCst));
        assert!(
            !holder_released.load(Ordering::SeqCst),
            "expiry waited for the held Engine lock"
        );
        assert!(
            elapsed < Duration::from_millis(1000),
            "expiry waited for the held Engine lock: {elapsed:?}"
        );
        let view = fixture.manager.view();
        assert_eq!(view.phase(), GreeterPhase::Unavailable);
        assert_eq!(view.account(), "");
        assert_eq!(view.secret_len(), 0);
        assert_eq!(view.step(), GreeterStep::Account);
        assert_eq!(view.focus(), GreeterFocus::Account);
        assert_eq!(view.challenge(), None);
        if let Some(attempt) = fixture.manager.attempt.as_ref() {
            assert!(matches!(
                attempt.phase,
                AttemptPhase::Invalidated | AttemptPhase::Settling
            ));
        }

        let _ = release_tx.send(());
        holder.join().expect("holder");
        assert!(holder_released.load(Ordering::SeqCst));
        poll_until(&mut fixture, |fixture| fixture.manager.attempt.is_none());
        assert_login_unavailable_form(&fixture);
        assert_ne!(
            fixture.manager.view().challenge(),
            Some(first),
            "expiry must recover on a fresh input challenge"
        );
        assert_ne!(
            fixture
                .engine
                .lock()
                .expect("engine")
                .system()
                .trusted_challenge(),
            engine_first
        );
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn poll_expires_an_unissued_challenge_while_the_engine_lock_is_held() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        fixture.bind_committer_to_manual_clock();
        let accept = Arc::new(AtomicBool::new(false));
        let accept_probe = accept.clone();
        fixture.manager.set_acceptance_probe(Arc::new(move || {
            if accept_probe.load(Ordering::SeqCst) {
                AcceptanceProbeResult::Accepted
            } else {
                AcceptanceProbeResult::Pending
            }
        }));
        fixture.manager.start().expect("start");
        let first = fixture.manager.view().challenge().expect("challenge");
        let engine_first = fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .trusted_challenge();
        submit_credentials(&mut fixture, "alice");
        assert_eq!(
            fixture.manager.attempt.as_ref().expect("attempt").phase,
            AttemptPhase::Verifying
        );
        assert_eq!(fixture.manager.view().account(), "alice");
        assert_eq!(fixture.manager.view().secret_len(), 7);

        let engine_for_holder = fixture.engine.clone();
        let (acquired_tx, acquired_rx) = channel();
        let (release_tx, release_rx) = channel::<()>();
        let holder = thread::spawn(move || {
            let _guard = engine_for_holder.lock().expect("engine held by holder");
            let _ = acquired_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
        });
        acquired_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("holder acquired the Engine lock");

        let timeout = fixture.manager.config.login_accept_timeout;
        let timeout_ns = timeout.as_nanos() as u64;
        fixture.clock.advance(timeout_ns - 1);
        let before_deadline = Instant::now();
        fixture.manager.poll();
        assert!(
            before_deadline.elapsed() < Duration::from_millis(2000),
            "poll waited for the held Engine lock before the deadline: {:?}",
            before_deadline.elapsed()
        );
        assert_eq!(
            fixture.manager.attempt.as_ref().expect("attempt").phase,
            AttemptPhase::Verifying
        );
        assert_eq!(fixture.manager.view().challenge(), Some(first));
        assert_eq!(fixture.manager.view().account(), "alice");
        assert_eq!(fixture.manager.view().secret_len(), 7);

        fixture.clock.advance(1);
        let at_deadline = Instant::now();
        fixture.manager.poll();
        assert!(
            at_deadline.elapsed() < Duration::from_millis(2000),
            "expiry waited for the held Engine lock: {:?}",
            at_deadline.elapsed()
        );
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Unavailable);
        assert_eq!(fixture.manager.view().account(), "");
        assert_eq!(fixture.manager.view().secret_len(), 0);
        assert_eq!(fixture.manager.view().step(), GreeterStep::Account);
        assert_eq!(fixture.manager.view().focus(), GreeterFocus::Account);
        assert_eq!(fixture.manager.view().challenge(), None);
        assert!(!fixture.manager.view().can_submit());
        fixture.type_text("bob");
        fixture.press(28);
        assert_eq!(fixture.manager.view().account(), "");
        assert_eq!(fixture.manager.view().secret_len(), 0);
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.launcher.spawns.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.manager.active_session(), None);
        if let Some(attempt) = fixture.manager.attempt.as_ref() {
            assert!(matches!(
                attempt.phase,
                AttemptPhase::Invalidated | AttemptPhase::Settling
            ));
        }

        let _ = release_tx.send(());
        holder.join().expect("holder");
        fixture.manager.poll();
        assert!(fixture.manager.attempt.is_none());
        assert_login_unavailable_form(&fixture);
        assert_ne!(
            fixture.manager.view().challenge(),
            Some(first),
            "expiry before a challenge was issued must recover on a fresh challenge"
        );
        assert_ne!(
            fixture
                .engine
                .lock()
                .expect("engine")
                .system()
                .trusted_challenge(),
            engine_first
        );
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.manager.active_session(), None);

        // The settled empty form is usable again for a fresh submission.
        accept.store(true, Ordering::SeqCst);
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |fixture| {
            fixture
                .manager
                .attempt
                .as_ref()
                .is_some_and(|attempt| attempt.phase == AttemptPhase::Running)
        });
        poll_until(&mut fixture, |fixture| {
            fixture.auth.starts.load(Ordering::SeqCst) == 1
        });
    }

    #[test]
    fn poll_expires_an_issued_challenge_while_the_engine_lock_is_held() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let release = auth.block_finish();
        let finish_entered = auth.finish_entered.clone();
        let mut fixture = Fixture::new(auth.clone());
        fixture.bind_committer_to_manual_clock();
        fixture.manager.start().expect("start");
        submit_credentials(&mut fixture, "alice");
        let wait_deadline = Instant::now() + Duration::from_secs(2);
        while finish_entered.load(Ordering::SeqCst) == 0 {
            fixture.manager.poll();
            assert!(
                Instant::now() < wait_deadline,
                "the real Starter worker did not reach the authentication gate"
            );
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 1);
        let old_challenge = fixture.manager.view().challenge().expect("auth challenge");
        let old_engine_challenge = fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .trusted_challenge();
        assert_eq!(
            old_engine_challenge,
            Some((old_challenge.id, old_challenge.generation))
        );
        let binding = fixture
            .manager
            .attempt
            .as_ref()
            .expect("attempt")
            .binding
            .expect("binding");

        let engine_for_holder = fixture.engine.clone();
        let (acquired_tx, acquired_rx) = channel();
        let (release_tx, release_rx) = channel::<()>();
        let holder = thread::spawn(move || {
            let _guard = engine_for_holder.lock().expect("engine held by holder");
            let _ = acquired_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
        });
        acquired_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("holder acquired the Engine lock");

        let timeout = fixture.manager.config.login_accept_timeout;
        let timeout_ns = timeout.as_nanos() as u64;
        fixture.clock.advance(timeout_ns - 1);
        let before_deadline = Instant::now();
        fixture.manager.poll();
        assert!(
            before_deadline.elapsed() < Duration::from_millis(2000),
            "poll waited for the held Engine lock before the deadline: {:?}",
            before_deadline.elapsed()
        );
        assert_eq!(
            fixture.manager.attempt.as_ref().expect("attempt").phase,
            AttemptPhase::Running
        );
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Authenticating);
        assert_eq!(fixture.manager.view().challenge(), Some(old_challenge));

        fixture.clock.advance(1);
        let at_deadline = Instant::now();
        fixture.manager.poll();
        assert!(
            at_deadline.elapsed() < Duration::from_millis(2000),
            "expiry waited for the held Engine lock: {:?}",
            at_deadline.elapsed()
        );
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Unavailable);
        assert_eq!(fixture.manager.view().account(), "");
        assert_eq!(fixture.manager.view().secret_len(), 0);
        assert_eq!(fixture.manager.view().step(), GreeterStep::Account);
        assert_eq!(fixture.manager.view().focus(), GreeterFocus::Account);
        assert_eq!(fixture.manager.view().challenge(), None);
        assert!(!fixture.manager.view().can_submit());
        fixture.type_text("bob");
        fixture.press(28);
        assert_eq!(fixture.manager.view().account(), "");
        assert_eq!(fixture.manager.view().secret_len(), 0);
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 1);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.launcher.spawns.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.manager.active_session(), None);
        let attempt = fixture.manager.attempt.as_ref().expect("owner retained");
        assert!(matches!(
            attempt.phase,
            AttemptPhase::Invalidated | AttemptPhase::Settling
        ));
        assert!(attempt.withdraw_job.is_none());
        assert_eq!(attempt.revoke, Some(binding));

        let _ = release_tx.send(());
        holder.join().expect("holder");
        // Let the real worker finish its denied segment and deliver the
        // result: only then does the owner have everything it needs to settle.
        drop(release);
        poll_until(&mut fixture, |fixture| fixture.manager.attempt.is_none());
        assert_login_unavailable_form(&fixture);
        let next = fixture
            .manager
            .view()
            .challenge()
            .expect("fresh challenge after revocation");
        assert_ne!(
            (next.id, next.generation),
            (old_challenge.id, old_challenge.generation)
        );
        {
            let engine = fixture.engine.lock().expect("engine");
            assert_eq!(engine.system().state(), SeatState::Greeter);
            assert_eq!(
                engine.system().trusted_challenge(),
                Some((next.id, next.generation))
            );
            assert_eq!(engine.login_count(), 0);
        }
        assert_eq!(fixture.manager.active_session(), None);
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 1);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.launcher.spawns.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn resume_stays_closed_until_the_retired_worker_close_returns() {
        let mut setup = blocked_resume();
        setup
            .entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("the retired resource must enter close on the original worker");
        assert_eq!(setup.close_count.load(Ordering::SeqCst), 1);
        assert!(setup.on_auth_worker.load(Ordering::SeqCst));
        assert!(!setup.close_timed_out.load(Ordering::SeqCst));
        assert_eq!(
            setup.fixture.manager.view().phase(),
            GreeterPhase::Unavailable
        );
        assert_eq!(setup.fixture.manager.view().challenge(), None);
        assert_eq!(setup.fixture.manager.view().account(), "");
        assert_eq!(setup.fixture.manager.view().secret_len(), 0);
        assert!(!setup.fixture.manager.view().can_submit());
        setup.fixture.type_text("bob");
        setup.fixture.press(28);
        assert_eq!(setup.fixture.manager.view().account(), "");
        assert_eq!(setup.fixture.manager.view().secret_len(), 0);
        assert!(setup.fixture.manager.attempt.is_none());
        assert_eq!(
            setup.fixture.auth.starts.load(Ordering::SeqCst),
            setup.starts_before
        );
        assert_eq!(
            setup.fixture.auth.credential_effects.load(Ordering::SeqCst),
            setup.credentials_before
        );
        assert_eq!(
            setup.fixture.auth.session_effects.load(Ordering::SeqCst),
            setup.sessions_before
        );
        assert_eq!(
            setup.fixture.launcher.spawns.load(Ordering::SeqCst),
            setup.spawns_before
        );
        assert_eq!(setup.fixture.manager.active_session(), None);
        {
            let engine = setup.fixture.engine.lock().expect("engine");
            assert_eq!(engine.system().state(), SeatState::Paused);
            assert!(
                engine
                    .system()
                    .lifecycle()
                    .pending_resume_generation()
                    .is_some(),
                "the accepted device ticket must stay pending until the close returns"
            );
            assert_eq!(engine.system().trusted_challenge(), None);
            assert_eq!(engine.login_count(), 0);
        }

        release_close_gate(&setup.close_gate);
        setup
            .finished_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("the retired close must return");
        assert!(!setup.close_timed_out.load(Ordering::SeqCst));
        poll_until(&mut setup.fixture, |fixture| {
            fixture.manager.view().phase() == GreeterPhase::Ready
        });
        let view = setup.fixture.manager.view();
        assert_eq!(view.notice(), GreeterNotice::None);
        assert_eq!(view.account(), "");
        assert_eq!(view.secret_len(), 0);
        assert_eq!(view.step(), GreeterStep::Account);
        assert_eq!(view.focus(), GreeterFocus::Account);
        let challenge = view.challenge().expect("fresh challenge");
        assert!(setup.fixture.manager.attempt.is_none());
        {
            let engine = setup.fixture.engine.lock().expect("engine");
            assert_eq!(engine.system().state(), SeatState::Greeter);
            assert_eq!(
                engine.system().lifecycle().pending_resume_generation(),
                None
            );
            assert_eq!(
                engine.system().trusted_challenge(),
                Some((challenge.id, challenge.generation))
            );
            assert_eq!(engine.login_count(), 0);
        }
        assert_eq!(setup.close_count.load(Ordering::SeqCst), 1);

        // The same generation now accepts an active fresh submission.
        submit_credentials(&mut setup.fixture, "alice");
        poll_until(&mut setup.fixture, |fixture| {
            fixture
                .manager
                .attempt
                .as_ref()
                .is_some_and(|attempt| attempt.phase == AttemptPhase::Running)
        });
        poll_until(&mut setup.fixture, |fixture| {
            fixture.auth.starts.load(Ordering::SeqCst) == setup.starts_before + 1
        });
    }

    #[test]
    fn resume_after_lost_trust_stays_closed_after_the_retired_close_returns() {
        let mut setup = blocked_resume();
        setup
            .entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("the retired resource must enter close on the original worker");
        assert_eq!(setup.close_count.load(Ordering::SeqCst), 1);
        let input_available = Arc::new(AtomicBool::new(false));
        let probe = input_available.clone();
        setup
            .fixture
            .manager
            .set_input_probe(Arc::new(move || probe.load(Ordering::SeqCst)));
        setup.fixture.manager.poll();
        assert_eq!(
            setup.fixture.manager.view().phase(),
            GreeterPhase::Unavailable
        );
        assert_eq!(setup.fixture.manager.view().challenge(), None);

        release_close_gate(&setup.close_gate);
        setup
            .finished_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("the retired close must return");
        poll_until(&mut setup.fixture, |fixture| {
            fixture.manager.deferred_cleanup.is_empty()
        });
        setup.fixture.manager.poll();
        assert_eq!(
            setup.fixture.manager.view().phase(),
            GreeterPhase::Unavailable
        );
        assert_eq!(setup.fixture.manager.view().challenge(), None);
        assert_eq!(setup.fixture.manager.view().account(), "");
        assert!(!setup.fixture.manager.view().can_submit());
        setup.fixture.type_text("bob");
        setup.fixture.press(28);
        assert_eq!(setup.fixture.manager.view().account(), "");
        assert!(setup.fixture.manager.attempt.is_none());
        assert_eq!(
            setup.fixture.auth.starts.load(Ordering::SeqCst),
            setup.starts_before
        );
        assert_eq!(
            setup.fixture.auth.credential_effects.load(Ordering::SeqCst),
            setup.credentials_before
        );
        assert_eq!(
            setup.fixture.auth.session_effects.load(Ordering::SeqCst),
            setup.sessions_before
        );
        assert_eq!(
            setup.fixture.launcher.spawns.load(Ordering::SeqCst),
            setup.spawns_before
        );
        let engine = setup.fixture.engine.lock().expect("engine");
        assert_eq!(engine.system().state(), SeatState::Paused);
        assert_eq!(engine.system().trusted_challenge(), None);
        assert_eq!(engine.login_count(), 0);
    }

    #[test]
    fn resume_with_an_expired_ticket_stays_closed_after_the_retired_close_returns() {
        let mut setup = blocked_resume();
        setup
            .entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("the retired resource must enter close on the original worker");
        assert_eq!(setup.close_count.load(Ordering::SeqCst), 1);
        setup
            .fixture
            .engine
            .lock()
            .expect("engine")
            .system_mut()
            .suspend();

        release_close_gate(&setup.close_gate);
        setup
            .finished_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("the retired close must return");
        poll_until(&mut setup.fixture, |fixture| {
            fixture.manager.deferred_cleanup.is_empty()
        });
        setup.fixture.manager.poll();
        assert_eq!(
            setup.fixture.manager.view().phase(),
            GreeterPhase::Unavailable
        );
        assert_eq!(setup.fixture.manager.view().challenge(), None);
        assert!(!setup.fixture.manager.view().can_submit());
        setup.fixture.type_text("bob");
        setup.fixture.press(28);
        assert_eq!(setup.fixture.manager.view().account(), "");
        assert!(setup.fixture.manager.attempt.is_none());
        assert_eq!(
            setup.fixture.auth.starts.load(Ordering::SeqCst),
            setup.starts_before
        );
        assert_eq!(
            setup.fixture.auth.credential_effects.load(Ordering::SeqCst),
            setup.credentials_before
        );
        assert_eq!(
            setup.fixture.auth.session_effects.load(Ordering::SeqCst),
            setup.sessions_before
        );
        assert_eq!(
            setup.fixture.launcher.spawns.load(Ordering::SeqCst),
            setup.spawns_before
        );
        let engine = setup.fixture.engine.lock().expect("engine");
        assert_eq!(engine.system().state(), SeatState::Paused);
        assert_eq!(
            engine.system().lifecycle().pending_resume_generation(),
            None,
            "a second stop withdrew the accepted device ticket"
        );
        assert_eq!(engine.system().trusted_challenge(), None);
        assert_eq!(engine.login_count(), 0);
    }

    fn key_event(challenge: GreeterChallenge, code: u32) -> TrustedInputEvent {
        TrustedInputEvent {
            challenge_id: challenge.id,
            challenge_generation: challenge.generation,
            device_id: 1,
            kind: "key".to_string(),
            code,
            pressed: true,
            x: 0,
            y: 0,
            contact_id: 0,
            phase: "none".to_string(),
        }
    }

    #[test]
    fn blocking_readback_and_probe_do_not_delay_deadline_expiry() {
        let timeout = Duration::from_secs(5);
        let timeout_ns = timeout.as_nanos() as u64;
        for blocked in ["readback", "probe"] {
            let auth = FakeAuth::new(vec![AuthDecision::Success {
                identity: identity("alice"),
                session: None,
            }]);
            let mut fixture = Fixture::new(auth.clone());
            fixture.bind_committer_to_manual_clock();
            let (entered_tx, entered_rx) = channel::<()>();
            let (release_tx, release_rx) = channel::<()>();
            let release_rx = Arc::new(Mutex::new(Some(release_rx)));
            let block_once = {
                let entered_tx = Mutex::new(entered_tx);
                let release_rx = release_rx.clone();
                let reached = Arc::new(AtomicBool::new(false));
                move || {
                    if !reached.swap(true, Ordering::SeqCst) {
                        let _ = entered_tx.lock().expect("entered").send(());
                        let receiver = release_rx.lock().expect("release").take();
                        if let Some(receiver) = receiver {
                            let _ = receiver.recv();
                        }
                    }
                }
            };
            let block_once = Arc::new(block_once);
            if blocked == "readback" {
                let block_once = block_once.clone();
                let source: SubmissionConfigSource = Arc::new(move || {
                    block_once();
                    Some(submission_config("gen-1", timeout))
                });
                fixture.manager.set_submission_config_source(source);
                fixture
                    .manager
                    .set_acceptance_probe(Arc::new(|| AcceptanceProbeResult::Accepted));
            } else {
                let source: SubmissionConfigSource =
                    Arc::new(move || Some(submission_config("gen-1", timeout)));
                fixture.manager.set_submission_config_source(source);
                let block_once = block_once.clone();
                fixture.manager.set_acceptance_probe(Arc::new(move || {
                    block_once();
                    AcceptanceProbeResult::Accepted
                }));
            }
            fixture.manager.start().expect("start");
            let first = fixture.manager.view().challenge().expect("challenge");
            let engine_first = fixture
                .engine
                .lock()
                .expect("engine")
                .system()
                .trusted_challenge();
            submit_credentials(&mut fixture, "alice");
            entered_rx
                .recv_timeout(Duration::from_secs(2))
                .unwrap_or_else(|_| panic!("{blocked}: the blocked dependency was not reached"));
            assert_eq!(fixture.manager.view().account(), "alice");
            assert_eq!(fixture.manager.view().secret_len(), 7);
            assert!(fixture.manager.view().challenge().is_some());

            let engine_for_holder = fixture.engine.clone();
            let (acquired_tx, acquired_rx) = channel::<()>();
            let (engine_release_tx, engine_release_rx) = channel::<()>();
            let holder_released = Arc::new(AtomicBool::new(false));
            let released_flag = holder_released.clone();
            let holder = thread::spawn(move || {
                let _guard = engine_for_holder.lock().expect("engine held");
                let _ = acquired_tx.send(());
                if engine_release_rx
                    .recv_timeout(Duration::from_secs(5))
                    .is_ok()
                {
                    released_flag.store(true, Ordering::SeqCst);
                }
            });
            acquired_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("holder acquired the Engine lock");

            fixture.clock.advance(timeout_ns);
            let poll_started = Instant::now();
            fixture.manager.poll();
            assert!(
                poll_started.elapsed() < Duration::from_millis(1000),
                "{blocked}: expiry waited for the blocked dependency or held Engine lock"
            );
            assert!(
                !holder_released.load(Ordering::SeqCst),
                "{blocked}: expiry waited for the held Engine lock"
            );
            let view = fixture.manager.view();
            assert_eq!(
                view.phase(),
                GreeterPhase::Unavailable,
                "{blocked}: an elapsed submission deadline must close the form"
            );
            assert_eq!(view.account(), "", "{blocked}: the account must be cleared");
            assert_eq!(
                view.secret_len(),
                0,
                "{blocked}: the secret must be cleared"
            );
            assert_eq!(
                view.challenge(),
                None,
                "{blocked}: the old challenge must be unusable"
            );
            assert!(
                !view.can_submit(),
                "{blocked}: the expired form cannot submit"
            );
            fixture.manager.handle_event(&key_event(first, 30));
            assert_eq!(
                fixture.manager.view().account(),
                "",
                "{blocked}: replayed input for the old challenge must have no effect"
            );
            fixture.type_text("bob");
            assert_eq!(fixture.manager.view().account(), "");
            fixture.press(28);
            assert_eq!(fixture.manager.view().account(), "");
            assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
            assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
            assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);

            // Release the blocked dependency first: its late Accepted result
            // must not start PAM, rotate a challenge or restore the old form.
            let _ = release_tx.send(());
            thread::sleep(Duration::from_millis(30));
            fixture.manager.poll();
            assert_eq!(
                fixture.manager.view().phase(),
                GreeterPhase::Unavailable,
                "{blocked}: the late dependency result must not reopen the form"
            );
            assert_eq!(fixture.manager.view().challenge(), None);
            assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
            assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
            assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);

            let _ = engine_release_tx.send(());
            holder.join().expect("holder");
            assert!(holder_released.load(Ordering::SeqCst));
            poll_until(&mut fixture, |fixture| {
                fixture.manager.attempt.is_none()
                    && fixture.manager.view().phase() == GreeterPhase::Ready
            });
            assert_login_unavailable_form(&fixture);
            assert_ne!(
                fixture.manager.view().challenge(),
                Some(first),
                "{blocked}: a dependency accepted after expiry must recover on a fresh form challenge"
            );
            assert_ne!(
                fixture
                    .engine
                    .lock()
                    .expect("engine")
                    .system()
                    .trusted_challenge(),
                engine_first
            );
            assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
            assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
            assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
            assert_eq!(fixture.engine.lock().expect("engine").login_count(), 0);
            assert_eq!(fixture.manager.active_session(), None);
            assert_eq!(fixture.launcher.spawns.load(Ordering::SeqCst), 0);
        }
    }

    #[test]
    fn backend_lock_across_deadline_does_not_block_expiry_or_republish_old_form() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let release_worker = auth.block_finish();
        let finish_entered = auth.finish_entered.clone();
        let mut fixture = Fixture::new(auth.clone());
        fixture.bind_committer_to_manual_clock();
        fixture.manager.start().expect("start");
        submit_credentials(&mut fixture, "alice");
        let wait_deadline = Instant::now() + Duration::from_secs(2);
        while finish_entered.load(Ordering::SeqCst) == 0 {
            fixture.manager.poll();
            assert!(
                Instant::now() < wait_deadline,
                "the real Starter worker did not reach the authentication gate"
            );
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Authenticating);
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 1);
        let old_challenge = fixture.manager.view().challenge().expect("auth challenge");
        assert_eq!(fixture.manager.view().account(), "alice");

        let backend = fixture.engine.lock().expect("engine").backend_handle();
        let (acquired_tx, acquired_rx) = channel::<()>();
        let (release_tx, release_rx) = channel::<()>();
        let holder_released = Arc::new(AtomicBool::new(false));
        let released_flag = holder_released.clone();
        let holder = thread::spawn(move || {
            let _guard = backend.lock().expect("backend held");
            let _ = acquired_tx.send(());
            if release_rx.recv_timeout(Duration::from_secs(5)).is_ok() {
                released_flag.store(true, Ordering::SeqCst);
            }
        });
        acquired_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("holder acquired the backend lock");
        let submissions_before = fixture.submissions();

        let timeout = fixture.manager.config.login_accept_timeout;
        fixture.clock.advance(timeout.as_nanos() as u64);
        let poll_started = Instant::now();
        fixture.manager.poll();
        assert!(
            poll_started.elapsed() < Duration::from_millis(1000),
            "expiry waited for the held backend lock: {:?}",
            poll_started.elapsed()
        );
        assert!(
            !holder_released.load(Ordering::SeqCst),
            "expiry waited for the held backend lock"
        );
        let view = fixture.manager.view();
        assert_eq!(view.phase(), GreeterPhase::Unavailable);
        assert_eq!(view.account(), "");
        assert_eq!(view.secret_len(), 0);
        assert_eq!(view.challenge(), None);
        assert!(!view.can_submit());
        fixture.manager.handle_event(&key_event(old_challenge, 30));
        assert_eq!(fixture.manager.view().account(), "");
        assert_eq!(
            fixture.submissions(),
            submissions_before,
            "no display submission may occur while the backend is held"
        );
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 1);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);

        let _ = release_tx.send(());
        holder.join().expect("holder");
        assert!(holder_released.load(Ordering::SeqCst));
        fixture.manager.poll();
        assert_eq!(
            fixture.manager.view().phase(),
            GreeterPhase::Unavailable,
            "the form stays closed until the original worker settles"
        );
        assert_eq!(fixture.manager.view().challenge(), None);

        drop(release_worker);
        poll_until(&mut fixture, |fixture| {
            fixture.manager.attempt.is_none()
                && fixture.manager.view().phase() == GreeterPhase::Ready
        });
        assert_login_unavailable_form(&fixture);
        let next = fixture.manager.view().challenge().expect("fresh challenge");
        assert_ne!(
            (next.id, next.generation),
            (old_challenge.id, old_challenge.generation),
            "the issued authentication challenge must be revoked and rotated"
        );
        {
            let engine = fixture.engine.lock().expect("engine");
            assert_eq!(engine.system().state(), SeatState::Greeter);
            assert_eq!(
                engine.system().trusted_challenge(),
                Some((next.id, next.generation))
            );
            assert_eq!(engine.login_count(), 0);
        }
        assert_eq!(fixture.manager.active_session(), None);
        assert_eq!(fixture.launcher.spawns.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 1);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn cancel_from_input_closes_old_challenge_until_settlement_completes() {
        let auth = FakeAuth::new(vec![
            AuthDecision::Success {
                identity: identity("alice"),
                session: None,
            },
            AuthDecision::Denied,
        ]);
        let release_worker = auth.block_finish();
        let finish_entered = auth.finish_entered.clone();
        let mut fixture = Fixture::new(auth.clone());
        fixture.manager.start().expect("start");
        submit_credentials(&mut fixture, "alice");
        let wait_deadline = Instant::now() + Duration::from_secs(2);
        while finish_entered.load(Ordering::SeqCst) == 0 {
            fixture.manager.poll();
            assert!(
                Instant::now() < wait_deadline,
                "the real Starter worker did not reach the authentication gate"
            );
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Authenticating);
        let old_challenge = fixture.manager.view().challenge().expect("auth challenge");
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 1);

        // Cancel through the real trusted-input path. Escape is key code 1.
        fixture.press(1);
        let view = fixture.manager.view();
        assert_eq!(view.phase(), GreeterPhase::Cancelled);
        assert_eq!(view.account(), "", "cancel must clear the account");
        assert_eq!(view.secret_len(), 0, "cancel must clear the secret");
        assert_eq!(view.challenge(), None, "cancel must drop the old challenge");
        assert_eq!(view.focus(), GreeterFocus::Account);
        assert!(!view.can_submit());
        fixture.manager.handle_event(&key_event(old_challenge, 30));
        fixture.type_text("bob");
        fixture.press(28);
        assert_eq!(
            fixture.manager.view().account(),
            "",
            "input bound to the old challenge must have no effect after cancel"
        );
        assert_eq!(fixture.manager.view().secret_len(), 0);
        assert_eq!(
            fixture.auth.starts.load(Ordering::SeqCst),
            1,
            "cancelled input must not start PAM"
        );
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.launcher.spawns.load(Ordering::SeqCst), 0);

        // While the original worker has not returned, the form cannot reopen.
        fixture.manager.poll();
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Cancelled);
        assert_eq!(fixture.manager.view().challenge(), None);
        assert!(!fixture.manager.view().can_submit());
        fixture.type_text("carol");
        assert_eq!(fixture.manager.view().account(), "");
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 1);

        drop(release_worker);
        poll_until(&mut fixture, |fixture| {
            fixture.manager.attempt.is_none() && fixture.manager.view().challenge().is_some()
        });
        let view = fixture.manager.view();
        assert_eq!(view.phase(), GreeterPhase::Cancelled);
        assert_eq!(view.account(), "");
        assert_eq!(view.secret_len(), 0);
        assert_eq!(view.focus(), GreeterFocus::Account);
        let fresh = view.challenge().expect("fresh retry challenge");
        assert_ne!(
            (fresh.id, fresh.generation),
            (old_challenge.id, old_challenge.generation),
            "the cancelled attempt's challenge must never be reused"
        );
        {
            let engine = fixture.engine.lock().expect("engine");
            assert_eq!(engine.system().state(), SeatState::Greeter);
            assert_eq!(
                engine.system().trusted_challenge(),
                Some((fresh.id, fresh.generation))
            );
            assert_eq!(engine.login_count(), 0);
        }
        assert_eq!(fixture.manager.active_session(), None);
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 1);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.launcher.spawns.load(Ordering::SeqCst), 0);
        fixture.manager.handle_event(&key_event(old_challenge, 30));
        assert_eq!(fixture.manager.view().account(), "");

        // The fresh form accepts a new slot submission.
        submit_credentials(&mut fixture, "bob");
        poll_until(&mut fixture, |fixture| {
            fixture.auth.starts.load(Ordering::SeqCst) == 2
        });
        assert_eq!(
            fixture
                .auth
                .seen
                .lock()
                .expect("seen")
                .last()
                .map(String::as_str),
            Some("bob")
        );
    }

    #[test]
    fn replacement_display_manager_stays_closed_until_original_worker_close_returns() {
        let close_timed_out = Arc::new(AtomicBool::new(false));
        let close_count = Arc::new(AtomicUsize::new(0));
        let on_auth_worker = Arc::new(AtomicBool::new(false));
        let (entered_tx, entered_rx) = channel::<()>();
        let (finished_tx, finished_rx) = channel::<()>();
        let (resource, close_gate) = blocking_cleanup_resource_with_completion(
            close_count.clone(),
            close_timed_out.clone(),
            Some(entered_tx),
            Some(finished_tx),
            Some(on_auth_worker.clone()),
        );
        let cleanup = TestCleanupExecutor::new();
        cleanup.stage(resource);
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut old = Fixture::with_cleanup(auth.clone(), false, cleanup.clone());
        old.manager.start().expect("start");
        submit_credentials(&mut old, "alice");
        poll_until(&mut old, |fixture| {
            fixture.manager.pending_session.is_some()
        });
        assert_eq!(close_count.load(Ordering::SeqCst), 0);
        let starts_before = auth.starts.load(Ordering::SeqCst);
        let credentials_before = auth.credential_effects.load(Ordering::SeqCst);
        let sessions_before = auth.session_effects.load(Ordering::SeqCst);

        let drop_started = Instant::now();
        let mut replacement = old.replacement();
        assert!(
            drop_started.elapsed() < Duration::from_millis(2000),
            "dropping the old display manager waited for the Starter worker close: {:?}",
            drop_started.elapsed()
        );
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("the original Starter worker must enter close after the old manager detaches");
        assert_eq!(close_count.load(Ordering::SeqCst), 1);
        assert!(
            on_auth_worker.load(Ordering::SeqCst),
            "the resource must be closed on the worker that created it"
        );
        assert!(!close_timed_out.load(Ordering::SeqCst));

        // The seat is reset to the Greeter while the original worker's close
        // is still blocked.
        replacement
            .engine
            .lock()
            .expect("engine")
            .abandon_login(1, 1);
        let engine_generation = replacement
            .engine
            .lock()
            .expect("engine")
            .system()
            .lifecycle()
            .seat_generation();
        assert_eq!(
            replacement.engine.lock().expect("engine").system().state(),
            SeatState::Greeter
        );

        replacement.manager.start().expect("replacement start");
        let view = replacement.manager.view();
        assert_eq!(
            view.phase(),
            GreeterPhase::Unavailable,
            "the replacement must not publish a fillable form before the old close returns"
        );
        assert_eq!(view.challenge(), None);
        assert_eq!(view.account(), "");
        assert_eq!(view.secret_len(), 0);
        assert!(!view.can_submit());
        replacement.press(30);
        replacement.manager.handle_event(&key_event(
            GreeterChallenge {
                id: 1,
                generation: 1,
            },
            30,
        ));
        replacement.press(28);
        assert_eq!(
            replacement.manager.view().account(),
            "",
            "real input must not reach the replacement form while the old close is outstanding"
        );
        assert_eq!(replacement.manager.view().secret_len(), 0);
        assert_eq!(
            replacement.manager.view().phase(),
            GreeterPhase::Unavailable
        );
        assert_eq!(replacement.manager.view().challenge(), None);
        assert!(replacement.manager.attempt.is_none());
        assert_eq!(
            replacement.auth.starts.load(Ordering::SeqCst),
            starts_before
        );
        assert_eq!(
            replacement.auth.credential_effects.load(Ordering::SeqCst),
            credentials_before
        );
        assert_eq!(
            replacement.auth.session_effects.load(Ordering::SeqCst),
            sessions_before
        );
        assert_eq!(replacement.launcher.spawns.load(Ordering::SeqCst), 0);
        replacement.manager.poll();
        assert_eq!(
            replacement.manager.view().phase(),
            GreeterPhase::Unavailable
        );
        assert_eq!(replacement.manager.view().challenge(), None);
        assert!(!close_timed_out.load(Ordering::SeqCst));
        assert_eq!(close_count.load(Ordering::SeqCst), 1);

        release_close_gate(&close_gate);
        finished_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("the original worker close must return");
        assert!(!close_timed_out.load(Ordering::SeqCst));
        assert_eq!(close_count.load(Ordering::SeqCst), 1);
        poll_until(&mut replacement, |fixture| {
            fixture.manager.view().phase() == GreeterPhase::Ready
                && fixture.manager.view().challenge().is_some()
        });
        let view = replacement.manager.view();
        assert_eq!(view.account(), "");
        assert_eq!(view.secret_len(), 0);
        assert_eq!(view.focus(), GreeterFocus::Account);
        let challenge = view.challenge().expect("fresh challenge");
        {
            let engine = replacement.engine.lock().expect("engine");
            assert_eq!(engine.system().state(), SeatState::Greeter);
            assert_eq!(
                engine.system().lifecycle().seat_generation(),
                engine_generation
            );
            assert_eq!(
                engine.system().trusted_challenge(),
                Some((challenge.id, challenge.generation))
            );
            assert_eq!(engine.login_count(), 0);
        }
        assert_eq!(replacement.manager.active_session(), None);
        replacement.type_text("bob");
        assert_eq!(replacement.manager.view().account(), "bob");
        replacement.press(28);
        replacement.type_text("hunter2");
        replacement.press(28);
        poll_until(&mut replacement, |fixture| {
            fixture.auth.starts.load(Ordering::SeqCst) == 2
        });
        assert_eq!(close_count.load(Ordering::SeqCst), 1);
        drop(replacement);
        assert_eq!(close_count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn complete_negative_result_while_engine_busy_retries_to_clean_form() {
        for unavailable in [false, true] {
            let label = if unavailable { "unavailable" } else { "denied" };
            let auth = FakeAuth::new(vec![
                if unavailable {
                    AuthDecision::Unavailable("authority down".to_string())
                } else {
                    AuthDecision::Denied
                },
                AuthDecision::Denied,
            ]);
            let release_worker = auth.block_finish();
            let finish_entered = auth.finish_entered.clone();
            let mut fixture = Fixture::new(auth.clone());
            fixture.manager.start().expect("start");
            submit_credentials(&mut fixture, "alice");
            let wait_deadline = Instant::now() + Duration::from_secs(2);
            while finish_entered.load(Ordering::SeqCst) == 0 {
                fixture.manager.poll();
                assert!(
                    Instant::now() < wait_deadline,
                    "{label}: the real Starter worker did not reach the authentication gate"
                );
                thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(fixture.manager.view().phase(), GreeterPhase::Authenticating);
            assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 1);
            let old_challenge = fixture.manager.view().challenge().expect("auth challenge");

            let engine_for_holder = fixture.engine.clone();
            let (acquired_tx, acquired_rx) = channel::<()>();
            let (release_tx, release_rx) = channel::<()>();
            let holder_released = Arc::new(AtomicBool::new(false));
            let released_flag = holder_released.clone();
            let holder = thread::spawn(move || {
                let _guard = engine_for_holder.lock().expect("engine held");
                let _ = acquired_tx.send(());
                if release_rx.recv_timeout(Duration::from_secs(5)).is_ok() {
                    released_flag.store(true, Ordering::SeqCst);
                }
            });
            acquired_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("holder acquired the Engine lock");
            drop(release_worker);

            let wait_deadline = Instant::now() + Duration::from_secs(2);
            while fixture.manager.view().account() != ""
                || fixture.manager.view().challenge().is_some()
            {
                assert!(
                    Instant::now() < wait_deadline,
                    "{label}: a complete negative result was not withdrawn while the Engine lock was held"
                );
                let poll_started = Instant::now();
                fixture.manager.poll();
                assert!(
                    poll_started.elapsed() < Duration::from_millis(1000),
                    "{label}: processing the result waited for the held Engine lock"
                );
                thread::sleep(Duration::from_millis(5));
            }
            assert!(
                !holder_released.load(Ordering::SeqCst),
                "{label}: the result path waited for the Engine lock"
            );
            assert_eq!(fixture.manager.view().account(), "");
            assert_eq!(fixture.manager.view().secret_len(), 0);
            assert_eq!(
                fixture.manager.view().challenge(),
                None,
                "{label}: the old challenge must be withdrawn immediately"
            );
            assert!(!fixture.manager.view().can_submit());
            fixture.manager.handle_event(&key_event(old_challenge, 30));
            assert_eq!(
                fixture.manager.view().account(),
                "",
                "{label}: input for the old challenge must have no effect"
            );
            assert_eq!(
                fixture.auth.starts.load(Ordering::SeqCst),
                1,
                "{label}: no new PAM may start while the result is pending"
            );
            assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
            assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
            assert_eq!(fixture.launcher.spawns.load(Ordering::SeqCst), 0);
            assert_ne!(fixture.manager.view().phase(), GreeterPhase::Ready);

            let _ = release_tx.send(());
            holder.join().expect("holder");
            assert!(holder_released.load(Ordering::SeqCst));
            poll_until(&mut fixture, |fixture| {
                fixture.manager.attempt.is_none() && fixture.manager.view().challenge().is_some()
            });
            if unavailable {
                assert_login_unavailable_form(&fixture);
            } else {
                let view = fixture.manager.view();
                assert_eq!(
                    view.phase(),
                    GreeterPhase::Failed,
                    "{label}: a denied result shows the generic login failure"
                );
                assert_eq!(view.status_label(), "LOGIN FAILED");
                assert_eq!(view.account(), "");
                assert_eq!(view.secret_len(), 0);
                assert_eq!(view.focus(), GreeterFocus::Account);
                assert!(view.challenge().is_some());
            }
            let fresh = fixture.manager.view().challenge().expect("fresh challenge");
            assert_ne!(
                (fresh.id, fresh.generation),
                (old_challenge.id, old_challenge.generation),
                "{label}: the failed attempt's challenge must never be reused"
            );
            {
                let engine = fixture.engine.lock().expect("engine");
                assert_eq!(engine.system().state(), SeatState::Greeter);
                assert_eq!(
                    engine.system().trusted_challenge(),
                    Some((fresh.id, fresh.generation))
                );
                assert_eq!(engine.login_count(), 0);
            }
            assert_eq!(fixture.manager.active_session(), None);
            assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 1);
            assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
            assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
            assert_eq!(fixture.launcher.spawns.load(Ordering::SeqCst), 0);
            fixture.manager.handle_event(&key_event(old_challenge, 30));
            assert_eq!(fixture.manager.view().account(), "");

            submit_credentials(&mut fixture, "bob");
            poll_until(&mut fixture, |fixture| {
                fixture.auth.starts.load(Ordering::SeqCst) == 2
            });
            assert_eq!(
                fixture
                    .auth
                    .seen
                    .lock()
                    .expect("seen")
                    .last()
                    .map(String::as_str),
                Some("bob"),
                "{label}: a fresh active submission must start a new authentication attempt"
            );
        }
    }

    /// Shared external assertions for an expired form before `DisplayManager::poll()`
    /// runs or while `poll()` is held on a barrier. Every check reads external
    /// form/auth/engine observations rather than ledger tags.
    fn assert_expired_form_external(
        form: &mut FormView,
        old_challenge: GreeterChallenge,
        engine: &Arc<Mutex<Engine>>,
        expected_engine_challenge: Option<(u64, u32)>,
        auth: &FakeAuth,
        launcher: &FakeLauncher,
    ) {
        assert_eq!(form.account(), "", "expired account must read empty");
        assert_eq!(form.secret_len(), 0, "expired secret must read empty");
        assert_eq!(
            form.challenge(),
            None,
            "expired form challenge must be invalidated"
        );
        assert!(!form.can_submit(), "expired form cannot submit");
        assert!(
            !form.type_char('z'),
            "typing into an expired form must be refused"
        );
        assert_eq!(form.account(), "", "refused typing must not mutate account");
        assert_eq!(
            form.secret_len(),
            0,
            "refused typing must not mutate secret"
        );
        assert!(
            form.submit(old_challenge).is_none(),
            "submitting with the old challenge after deadline must be refused"
        );
        assert_eq!(
            engine.lock().expect("engine").system().trusted_challenge(),
            expected_engine_challenge,
            "expiry before poll must not issue a new Engine challenge"
        );
        assert_eq!(auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(auth.session_effects.load(Ordering::SeqCst), 0);
        assert_eq!(launcher.spawns.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn deadline_expiry_closes_form_before_display_manager_poll_runs() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        fixture.bind_committer_to_manual_clock();
        let accept = Arc::new(AtomicBool::new(false));
        let accept_probe = accept.clone();
        fixture.manager.set_acceptance_probe(Arc::new(move || {
            if accept_probe.load(Ordering::SeqCst) {
                AcceptanceProbeResult::Accepted
            } else {
                AcceptanceProbeResult::Pending
            }
        }));
        fixture.manager.start().expect("start");
        let first_handle = fixture.manager.form_handle();
        let old_challenge = fixture.manager.view().challenge().expect("challenge");
        let engine_first = fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .trusted_challenge();

        submit_credentials(&mut fixture, "alice");
        assert_eq!(fixture.manager.view().account(), "alice");
        assert_eq!(fixture.manager.view().secret_len(), 7);
        assert!(fixture.manager.view().can_submit());
        assert_eq!(fixture.manager.view().challenge(), Some(old_challenge));

        // Advance the manual clock to the original deadline without calling
        // `DisplayManager::poll()`.
        let timeout = fixture.manager.config.login_accept_timeout;
        fixture.clock.advance(timeout.as_nanos() as u64);

        // Replay old-challenge input through DisplayManager::handle_event
        // without ever polling DM.
        fixture.manager.handle_event(&key_event(old_challenge, 30));
        let projection = fixture.manager.view();
        assert_eq!(projection.account(), "");
        assert_eq!(projection.secret_len(), 0);
        assert_eq!(projection.challenge(), None);
        assert!(!projection.can_submit());
        assert_eq!(projection.phase(), GreeterPhase::Unavailable);

        let mut form = FormView::new(fixture.authority.clone(), first_handle);
        assert_expired_form_external(
            &mut form,
            old_challenge,
            &fixture.engine,
            engine_first,
            &fixture.auth,
            &fixture.launcher,
        );

        // Once DM resumes polling, the reopened form must receive a new
        // FormHandle; the old handle can never reopen or access it.
        poll_until(&mut fixture, |fixture| {
            fixture.manager.attempt.is_none()
                && fixture.manager.view().phase() == GreeterPhase::Ready
        });
        let reopened_handle = fixture.manager.form_handle();
        assert_ne!(
            reopened_handle, first_handle,
            "reopening after expiry must issue a fresh FormHandle"
        );
        let mut stale_form = FormView::new(fixture.authority.clone(), first_handle);
        assert!(!stale_form.type_char('x'));
        assert_eq!(stale_form.account(), "");
        assert_eq!(stale_form.secret_len(), 0);
        assert_eq!(stale_form.challenge(), None);
        assert!(!stale_form.can_submit());
    }

    #[test]
    fn deadline_expiry_closes_form_while_display_manager_poll_is_held_on_barrier() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        fixture.bind_committer_to_manual_clock();
        let (probe_entered_tx, probe_entered_rx) = channel::<()>();
        let (probe_release_tx, probe_release_rx) = channel::<()>();
        let probe_entered_tx = Mutex::new(Some(probe_entered_tx));
        let probe_release_rx = Mutex::new(Some(probe_release_rx));
        let hold_next_poll = Arc::new(AtomicBool::new(false));
        let hold_flag = hold_next_poll.clone();
        fixture.manager.set_input_probe(Arc::new(move || {
            if hold_flag.swap(false, Ordering::SeqCst) {
                if let Some(tx) = probe_entered_tx.lock().expect("entered").take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = probe_release_rx.lock().expect("release").take() {
                    let _ = rx.recv_timeout(Duration::from_secs(5));
                }
            }
            true
        }));
        fixture
            .manager
            .set_acceptance_probe(Arc::new(|| AcceptanceProbeResult::Pending));
        fixture.manager.start().expect("start");
        let first_handle = fixture.manager.form_handle();
        let old_challenge = fixture.manager.view().challenge().expect("challenge");
        let engine_first = fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .trusted_challenge();

        submit_credentials(&mut fixture, "alice");
        assert_eq!(fixture.manager.view().account(), "alice");
        assert_eq!(fixture.manager.view().secret_len(), 7);
        assert!(fixture.manager.view().can_submit());

        let authority = fixture.authority.clone();
        let engine = fixture.engine.clone();
        let clock = fixture.clock.clone();
        let auth_ref = fixture.auth.clone();
        let launcher_ref = fixture.launcher.clone();
        let timeout = fixture.manager.config.login_accept_timeout;

        // Enter `DisplayManager::poll()` on a worker thread and hold it on the
        // input-probe barrier (not holding the authority lock).
        hold_next_poll.store(true, Ordering::SeqCst);
        let mut manager = fixture.manager;
        let poller = thread::spawn(move || {
            manager.poll();
            manager
        });
        probe_entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("poll must enter and pause on the barrier");

        // Advance the manual clock past the original deadline while poll() is
        // still blocked on the barrier, and observe the form via the shared
        // authority + FormHandle through the same form-access operation.
        clock.advance(timeout.as_nanos() as u64);
        let mut shared_form = FormView::new(authority.clone(), first_handle);
        assert_expired_form_external(
            &mut shared_form,
            old_challenge,
            &engine,
            engine_first,
            &auth_ref,
            &launcher_ref,
        );

        let _ = probe_release_tx.send(());
        let mut manager = poller.join().expect("poller thread");
        let deadline = Instant::now() + Duration::from_secs(2);
        while manager.attempt.is_some() || manager.view().phase() != GreeterPhase::Ready {
            assert!(
                Instant::now() < deadline,
                "manager did not settle and reopen after barrier release"
            );
            manager.poll();
            thread::sleep(Duration::from_millis(5));
        }
        assert_ne!(
            manager.form_handle(),
            first_handle,
            "reopening after barrier release must issue a fresh FormHandle"
        );
        assert_ne!(
            engine.lock().expect("engine").system().trusted_challenge(),
            engine_first
        );
        assert_eq!(auth_ref.starts.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn unexpired_form_stays_editable_and_can_submit_actively() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        fixture.bind_committer_to_manual_clock();
        let accept = Arc::new(AtomicBool::new(false));
        let accept_probe = accept.clone();
        fixture.manager.set_acceptance_probe(Arc::new(move || {
            if accept_probe.load(Ordering::SeqCst) {
                AcceptanceProbeResult::Accepted
            } else {
                AcceptanceProbeResult::Pending
            }
        }));
        fixture.manager.start().expect("start");
        let handle = fixture.manager.form_handle();
        let challenge = fixture.manager.view().challenge().expect("challenge");

        // Type and advance before deadline: the form remains editable and
        // submittable.
        fixture.type_text("alice");
        assert_eq!(fixture.manager.view().account(), "alice");
        fixture.press(28);
        fixture.type_text("hunter");
        let mut form = FormView::new(fixture.authority.clone(), handle);
        assert!(
            form.type_char('2'),
            "unexpired form must accept character edits"
        );
        assert_eq!(form.account(), "alice");
        assert_eq!(form.secret_len(), 7);
        assert_eq!(form.challenge(), Some(challenge));
        assert!(form.can_submit(), "unexpired form must allow submission");

        // Submit before the deadline, then advance to just 1ns before expiry:
        // fields remain intact and accepting starts PAM once.
        fixture.press(28);
        let timeout = fixture.manager.config.login_accept_timeout;
        fixture.clock.advance(timeout.as_nanos() as u64 - 1);
        assert_eq!(fixture.manager.view().account(), "alice");
        assert_eq!(fixture.manager.view().secret_len(), 7);
        assert!(fixture.manager.view().can_submit());
        assert_eq!(fixture.manager.view().challenge(), Some(challenge));

        accept.store(true, Ordering::SeqCst);
        poll_until(&mut fixture, |fixture| {
            fixture.manager.view().phase() == GreeterPhase::Preparing
        });
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 1);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 1);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 1);
    }

    fn authenticating_transition_count(engine: &Arc<Mutex<Engine>>) -> usize {
        engine
            .lock()
            .expect("engine")
            .trace()
            .events()
            .iter()
            .filter(|event| {
                event.event_name == seatloom_core::diagnostic::TraceName::SeatState
                    && event.transition.as_deref() == Some("authenticating")
            })
            .count()
    }

    #[test]
    fn retained_public_view_handle_reads_empty_after_expiry_without_poll_or_during_rasterization() {
        // Scenario A: keep the exact same public FormView object obtained
        // before active submission, advance ManualClock to the original
        // deadline without calling DisplayManager::poll(), and read back
        // through that same retained object.
        {
            let auth = FakeAuth::new(vec![AuthDecision::Success {
                identity: identity("alice"),
                session: None,
            }]);
            let mut fixture = Fixture::new(auth);
            fixture.bind_committer_to_manual_clock();
            fixture
                .manager
                .set_acceptance_probe(Arc::new(|| AcceptanceProbeResult::Pending));
            fixture.manager.start().expect("start");

            fixture.type_text("alice");
            fixture.press(28);
            fixture.type_text("hunter2");
            let retained = fixture.manager.view();
            assert_eq!(retained.account(), "alice");
            assert_eq!(retained.secret_len(), 7);
            assert!(retained.can_submit());
            assert!(retained.challenge().is_some());

            fixture.press(28);
            let timeout = fixture.manager.config.login_accept_timeout;
            fixture.clock.advance(timeout.as_nanos() as u64);

            assert_eq!(retained.account(), "");
            assert_eq!(retained.secret_len(), 0);
            assert_eq!(retained.challenge(), None);
            assert!(!retained.can_submit());
            assert_eq!(retained.phase(), GreeterPhase::Unavailable);
        }

        // Scenario B: keep the exact same public FormView object obtained
        // before active submission; hold frame rasterization on a barrier
        // during a redraw and advance ManualClock to the original deadline
        // before releasing the barrier. Reading through the retained object
        // must complete while rasterization is still held and read empty.
        {
            let auth = FakeAuth::new(vec![AuthDecision::Success {
                identity: identity("alice"),
                session: None,
            }]);
            let mut fixture = Fixture::new(auth);
            fixture.bind_committer_to_manual_clock();
            fixture
                .manager
                .set_acceptance_probe(Arc::new(|| AcceptanceProbeResult::Pending));
            fixture.manager.start().expect("start");

            fixture.type_text("alice");
            fixture.press(28);
            fixture.type_text("hunter2");
            let retained = fixture.manager.view();
            assert_eq!(retained.account(), "alice");
            assert_eq!(retained.secret_len(), 7);
            assert!(retained.can_submit());

            let (raster_entered_tx, raster_entered_rx) = channel::<()>();
            let (raster_release_tx, raster_release_rx) = channel::<()>();
            let raster_entered_tx = Mutex::new(Some(raster_entered_tx));
            let raster_release_rx = Mutex::new(Some(raster_release_rx));
            fixture
                .manager
                .committer()
                .set_before_frame_rasterize(move || {
                    if let Some(tx) = raster_entered_tx.lock().expect("entered").take() {
                        let _ = tx.send(());
                    }
                    if let Some(rx) = raster_release_rx.lock().expect("release").take() {
                        let _ = rx.recv_timeout(Duration::from_secs(5));
                    }
                });

            fixture.press(28);
            let clock = fixture.clock.clone();
            let timeout = fixture.manager.config.login_accept_timeout;
            let mut manager = fixture.manager;
            let redrawer = thread::spawn(move || {
                let mut view = manager.view.clone();
                let _ = manager.committer().commit_redraw(
                    &mut view,
                    PublicationGate {
                        trusted: true,
                        settled: true,
                    },
                );
                manager
            });
            raster_entered_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("redraw must pause at the rasterization barrier");

            clock.advance(timeout.as_nanos() as u64);

            let (read_done_tx, read_done_rx) = channel();
            let retained_reader = retained.clone();
            let reader = thread::spawn(move || {
                let snapshot = (
                    retained_reader.account(),
                    retained_reader.secret_len(),
                    retained_reader.challenge(),
                    retained_reader.can_submit(),
                    retained_reader.phase(),
                );
                let _ = read_done_tx.send(snapshot);
            });
            let observed = read_done_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("reading the retained view handle must not block on held rasterization");
            reader.join().expect("reader thread");

            assert_eq!(observed.0, "");
            assert_eq!(observed.1, 0);
            assert_eq!(observed.2, None);
            assert!(!observed.3);
            assert_eq!(observed.4, GreeterPhase::Unavailable);

            let _ = raster_release_tx.send(());
            let _manager = redrawer.join().expect("redrawer thread");
        }
    }

    #[test]
    fn stale_form_handle_reopen_is_refused_without_disturbing_current_form_or_submission() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        fixture.bind_committer_to_manual_clock();
        let accept = Arc::new(AtomicBool::new(false));
        let accept_probe = accept.clone();
        fixture.manager.set_acceptance_probe(Arc::new(move || {
            if accept_probe.load(Ordering::SeqCst) {
                AcceptanceProbeResult::Accepted
            } else {
                AcceptanceProbeResult::Pending
            }
        }));
        fixture.manager.start().expect("start");
        let mut stale_view = fixture.manager.view();
        let old_handle = stale_view.handle();

        // Close and genuinely reopen the form through expiry + poll so a fresh
        // FormHandle owns the reopened form.
        submit_credentials(&mut fixture, "alice");
        let timeout = fixture.manager.config.login_accept_timeout;
        fixture.clock.advance(timeout.as_nanos() as u64);
        poll_until(&mut fixture, |fixture| {
            fixture.manager.attempt.is_none()
                && fixture.manager.view().phase() == GreeterPhase::Ready
        });
        let current_handle = fixture.manager.form_handle();
        assert_ne!(current_handle, old_handle);

        // Submit on the reopened form and hold acceptance pending.
        submit_credentials(&mut fixture, "alice");
        let expected_challenge = fixture
            .manager
            .view()
            .challenge()
            .expect("reopened form challenge");
        assert_eq!(fixture.manager.view().account(), "alice");
        assert_eq!(fixture.manager.view().secret_len(), 7);

        // Send the stale handle to the exact same reopen entry.
        assert!(
            !stale_view.reopen(None),
            "a superseded handle must be refused by reopen"
        );
        assert_eq!(fixture.manager.form_handle(), current_handle);
        assert_eq!(fixture.manager.view().account(), "alice");
        assert_eq!(fixture.manager.view().secret_len(), 7);
        assert_eq!(fixture.manager.view().challenge(), Some(expected_challenge));

        // Release the valid acceptance: the real authenticator must see the
        // new submission start exactly once.
        accept.store(true, Ordering::SeqCst);
        poll_until(&mut fixture, |fixture| {
            fixture.auth.starts.load(Ordering::SeqCst) == 1
        });
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 1);
        assert_eq!(
            fixture.auth.seen.lock().expect("seen").clone(),
            vec!["alice".to_string()]
        );
        assert_eq!(
            fixture
                .auth
                .seen_secret_lens
                .lock()
                .expect("seen secret lengths")
                .clone(),
            vec!["hunter2".len()]
        );
    }

    #[test]
    fn inflight_submission_freezes_credentials_and_subsequent_refill_requires_active_submit() {
        // Round 1: submit X ("alice" / "hunter2"), hold acceptance, attempt to
        // rewrite to Y through real trusted input and form edit entries, then
        // release acceptance. Fields stay X and PAM receives X once, never Y.
        let auth = FakeAuth::new(vec![
            AuthDecision::Success {
                identity: identity("alice"),
                session: None,
            },
            AuthDecision::Success {
                identity: identity("bob"),
                session: None,
            },
        ]);
        let mut fixture = Fixture::new(auth.clone());
        let accept = Arc::new(AtomicBool::new(false));
        let accept_probe = accept.clone();
        fixture.manager.set_acceptance_probe(Arc::new(move || {
            if accept_probe.load(Ordering::SeqCst) {
                AcceptanceProbeResult::Accepted
            } else {
                AcceptanceProbeResult::Pending
            }
        }));
        fixture.manager.start().expect("start");
        submit_credentials(&mut fixture, "alice");
        let challenge = fixture.manager.view().challenge().expect("challenge");

        // Attempt to rewrite secret and account via real trusted input and
        // pointer/edit entries while the submission is in flight.
        fixture.press(14);
        fixture.type_text("yy");
        let layout = fixture.manager.view.layout(640, 480);
        fixture.manager.handle_event(&TrustedInputEvent {
            challenge_id: challenge.id,
            challenge_generation: challenge.generation,
            device_id: 1,
            kind: "button".to_string(),
            code: 0,
            pressed: true,
            x: (layout.account.x + 4) as i32,
            y: (layout.account.y + 4) as i32,
            contact_id: 0,
            phase: "none".to_string(),
        });
        fixture.type_text("bob");
        fixture.manager.view.set_account("bob");

        assert_eq!(fixture.manager.view().account(), "alice");
        assert_eq!(fixture.manager.view().secret_len(), "hunter2".len());

        accept.store(true, Ordering::SeqCst);
        poll_until(&mut fixture, |fixture| {
            fixture.auth.starts.load(Ordering::SeqCst) == 1
        });
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 1);
        assert_eq!(
            fixture.auth.seen.lock().expect("seen").clone(),
            vec!["alice".to_string()]
        );
        assert_eq!(
            fixture
                .auth
                .seen_secret_lens
                .lock()
                .expect("seen secret lengths")
                .clone(),
            vec!["hunter2".len()]
        );

        // Round 2 (fresh fixture): submit X, cancel while acceptance is held,
        // release the old acceptance (zero PAM), refill Y without submitting
        // (still zero PAM), then actively submit Y (exactly one delivery of Y).
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("bob"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        let accept = Arc::new(AtomicBool::new(false));
        let accept_probe = accept.clone();
        fixture.manager.set_acceptance_probe(Arc::new(move || {
            if accept_probe.load(Ordering::SeqCst) {
                AcceptanceProbeResult::Accepted
            } else {
                AcceptanceProbeResult::Pending
            }
        }));
        fixture.manager.start().expect("start");
        submit_credentials(&mut fixture, "alice");
        // Escape cancels unconditionally even while the submission is frozen.
        fixture.press(1);
        accept.store(true, Ordering::SeqCst);
        poll_until(&mut fixture, |fixture| fixture.manager.attempt.is_none());
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);

        // Refill Y without pressing Enter/Submit: zero PAM calls.
        fixture.type_text("bob");
        fixture.press(28);
        fixture.type_text("newpass99");
        for _ in 0..5 {
            fixture.manager.poll();
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);

        // Now actively submit Y: exactly one delivery of Y.
        fixture.press(28);
        poll_until(&mut fixture, |fixture| {
            fixture.auth.starts.load(Ordering::SeqCst) == 1
        });
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 1);
        assert_eq!(
            fixture.auth.seen.lock().expect("seen").clone(),
            vec!["bob".to_string()]
        );
        assert_eq!(
            fixture
                .auth
                .seen_secret_lens
                .lock()
                .expect("seen secret lengths")
                .clone(),
            vec!["newpass99".len()]
        );
    }

    #[test]
    fn begin_auth_transaction_linearizes_challenge_issuance_and_secret_consumption_at_deadline() {
        // Expired at the final gate (Engine + JobRegistry guards acquired,
        // authority ledger lock not yet taken): zero authenticating challenge
        // transitions, zero secret deliveries, zero PAM starts.
        {
            let auth = FakeAuth::new(vec![AuthDecision::Success {
                identity: identity("alice"),
                session: None,
            }]);
            let mut fixture = Fixture::new(auth.clone());
            fixture.bind_committer_to_manual_clock();
            fixture
                .manager
                .set_acceptance_probe(Arc::new(|| AcceptanceProbeResult::Accepted));
            fixture.manager.start().expect("start");
            let before_transitions = authenticating_transition_count(&fixture.engine);
            let initial_engine_challenge = fixture
                .engine
                .lock()
                .expect("engine")
                .system()
                .trusted_challenge();
            let timeout = fixture.manager.config.login_accept_timeout;
            let clock = fixture.clock.clone();
            let reached_gate = Arc::new(AtomicBool::new(false));
            let reached_in_hook = reached_gate.clone();
            fixture
                .manager
                .committer()
                .set_before_begin_auth_final_gate(move |_, _| {
                    reached_in_hook.store(true, Ordering::SeqCst);
                    clock.advance(timeout.as_nanos() as u64);
                });

            submit_credentials(&mut fixture, "alice");
            poll_until(&mut fixture, |fixture| {
                reached_gate.load(Ordering::SeqCst) && fixture.manager.attempt.is_none()
            });

            assert!(
                reached_gate.load(Ordering::SeqCst),
                "acceptance must reach the pre-authority commit gate"
            );
            assert_eq!(
                authenticating_transition_count(&fixture.engine) - before_transitions,
                0,
                "expiry at the linearized commit gate must emit zero authenticating challenge transitions"
            );
            assert_login_unavailable_form(&fixture);
            assert_ne!(
                fixture
                    .engine
                    .lock()
                    .expect("engine")
                    .system()
                    .trusted_challenge(),
                initial_engine_challenge,
                "expiry at the linearized commit gate must recover on a fresh Greeter challenge"
            );
            assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
            assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
            assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
        }

        // Control at deadline - 1ns: exactly one authenticating transition,
        // one secret delivery, one PAM start.
        {
            let auth = FakeAuth::new(vec![AuthDecision::Success {
                identity: identity("alice"),
                session: None,
            }]);
            let mut fixture = Fixture::new(auth.clone());
            fixture.bind_committer_to_manual_clock();
            fixture
                .manager
                .set_acceptance_probe(Arc::new(|| AcceptanceProbeResult::Accepted));
            fixture.manager.start().expect("start");
            let before_transitions = authenticating_transition_count(&fixture.engine);
            let timeout = fixture.manager.config.login_accept_timeout;
            let clock = fixture.clock.clone();
            fixture
                .manager
                .committer()
                .set_before_begin_auth_final_gate(move |_, _| {
                    clock.advance(timeout.as_nanos() as u64 - 1);
                });

            submit_credentials(&mut fixture, "alice");
            poll_until(&mut fixture, |fixture| {
                fixture.manager.view().phase() == GreeterPhase::Preparing
            });

            assert_eq!(
                authenticating_transition_count(&fixture.engine) - before_transitions,
                1,
                "control before deadline must emit exactly one authenticating transition"
            );
            assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 1);
            assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 1);
            assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn complete_negative_seals_old_form_before_deadline_without_poll_and_recovers_after_settlement()
    {
        let auth = FakeAuth::new(vec![
            AuthDecision::Success {
                identity: identity("alice"),
                session: None,
            },
            AuthDecision::Success {
                identity: identity("alice"),
                session: None,
            },
        ]);
        let mut fixture = Fixture::new(auth.clone());
        fixture.bind_committer_to_manual_clock();
        let probe_reject = Arc::new(AtomicBool::new(true));
        let probe_flag = probe_reject.clone();
        fixture.manager.set_acceptance_probe(Arc::new(move || {
            if probe_flag.load(Ordering::SeqCst) {
                AcceptanceProbeResult::Rejected("login authority rejected")
            } else {
                AcceptanceProbeResult::Accepted
            }
        }));
        let (revoked_tx, revoked_rx) = channel::<()>();
        let revoked_tx = Mutex::new(Some(revoked_tx));
        fixture.manager.set_on_acceptance_revoked(move || {
            if let Some(tx) = revoked_tx.lock().expect("revoked_tx").take() {
                let _ = tx.send(());
            }
        });
        fixture.manager.start().expect("start");

        let before_transitions = authenticating_transition_count(&fixture.engine);
        let retained = fixture.manager.view();
        let first_challenge = retained.challenge().expect("initial challenge");
        let first_handle = fixture.manager.form_handle();
        fixture.type_text("alice");
        fixture.press(28);
        fixture.type_text("hunter2");
        assert_eq!(retained.account(), "alice");
        assert_eq!(retained.secret_len(), 7);
        assert!(retained.can_submit());

        // Submit and wait strictly for the authority termination to return,
        // without advancing the clock to the deadline and without calling poll().
        fixture.press(28);
        revoked_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("complete negative must revoke through authority");

        // Before poll() and well before the deadline: the retained old form
        // must already read empty, reject edits, and have zero secret/PAM/auth effects.
        assert_eq!(retained.account(), "");
        assert_eq!(retained.secret_len(), 0);
        assert_eq!(retained.challenge(), None);
        assert!(!retained.can_submit());
        assert_eq!(retained.phase(), GreeterPhase::Unavailable);
        fixture
            .manager
            .handle_event(&key_event(first_challenge, 48));
        fixture.type_text_tagged(first_challenge, "bob");
        fixture.press_tagged(first_challenge, 28);
        assert_eq!(retained.account(), "");
        assert_eq!(retained.secret_len(), 0);
        assert_eq!(
            authenticating_transition_count(&fixture.engine) - before_transitions,
            0,
            "complete negative must not emit any authenticating transition"
        );
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);

        // Settle through poll(): a new form generation and rotated Greeter
        // input challenge appear, still with zero authenticating transitions.
        poll_until(&mut fixture, |fixture| {
            fixture.manager.attempt.is_none() && fixture.manager.view().challenge().is_some()
        });
        assert_eq!(
            authenticating_transition_count(&fixture.engine) - before_transitions,
            0,
            "recovery from pre-challenge rejection must rotate only Greeter input challenge"
        );
        assert_login_unavailable_form(&fixture);
        let recovered_handle = fixture.manager.form_handle();
        let recovered_challenge = fixture
            .manager
            .view()
            .challenge()
            .expect("rotated Greeter challenge");
        assert_ne!(recovered_handle, first_handle);
        assert_ne!(recovered_challenge, first_challenge);
        // The old retained handle stays sealed and never follows the new generation.
        assert_eq!(retained.account(), "");
        assert_eq!(retained.secret_len(), 0);
        assert_eq!(retained.challenge(), None);
        assert!(!retained.can_submit());

        // The recovered form accepts an active manual resubmission.
        probe_reject.store(false, Ordering::SeqCst);
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |fixture| {
            fixture.manager.view().phase() == GreeterPhase::Preparing
        });
        assert_eq!(
            authenticating_transition_count(&fixture.engine) - before_transitions,
            1
        );
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 1);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 1);
    }

    /// Run one fillable redraw through the same real backend guard /
    /// ready-ack / release handshake. The only difference between the revoked
    /// and unrevoked rounds is whether the ManualClock advances to the
    /// original deadline while the submit hook is paused.
    #[test]
    fn sealed_latch_during_backend_pre_submit_publishes_no_frame() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth);
        fixture.manager.start().expect("start");
        fixture.recorded_system.lock().expect("recorded").clear();
        let recorded = fixture.recorded_system.clone();
        let gate = fixture.manager.gate();
        let (entered_tx, entered_rx) = channel::<()>();
        let (release_tx, release_rx) = channel::<()>();
        let entered_tx = Mutex::new(Some(entered_tx));
        let release_rx = Mutex::new(Some(release_rx));
        fixture
            .manager
            .committer()
            .set_before_backend_submit(move || {
                if let Some(tx) = entered_tx.lock().expect("entered_tx").take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = release_rx.lock().expect("release_rx").take() {
                    let _ = rx.recv_timeout(Duration::from_secs(5));
                }
            });
        let mut manager = fixture.manager;
        let redrawer = thread::spawn(move || {
            let mut view = manager.view.clone();
            let outcome = manager.committer().commit_redraw(
                &mut view,
                PublicationGate {
                    trusted: true,
                    settled: true,
                },
            );
            (manager, outcome)
        });
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("redraw must pause immediately before backend submit");
        gate.seal_effect_latch();
        let _ = release_tx.send(());
        let (_manager, outcome) = redrawer.join().expect("redrawer");
        assert!(
            matches!(
                outcome,
                CommitOutcome::Rejected(message) if message.contains("effects are sealed")
            ),
            "a frame whose backend write is sealed must be rejected at the write port"
        );
        assert!(
            recorded.lock().expect("recorded").is_empty(),
            "a sealed backend write port must publish no frame"
        );
    }

    #[test]
    fn sealed_latch_while_waiting_for_backend_lock_publishes_no_frame() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth);
        fixture.manager.start().expect("start");
        fixture.recorded_system.lock().expect("recorded").clear();
        let recorded = fixture.recorded_system.clone();
        let gate = fixture.manager.gate();
        let backend = fixture.engine.lock().expect("engine").backend_handle();
        let (locked_tx, locked_rx) = channel::<()>();
        let (release_holder_tx, release_holder_rx) = channel::<()>();
        let locked_tx = Mutex::new(Some(locked_tx));
        let release_holder_rx = Mutex::new(Some(release_holder_rx));
        let holder_slot: Arc<Mutex<Option<thread::JoinHandle<()>>>> = Arc::new(Mutex::new(None));
        let holder_slot_hook = holder_slot.clone();
        let backend_for_hook = backend;
        fixture
            .manager
            .committer()
            .set_before_frame_rasterize(move || {
                if let Some(tx) = locked_tx.lock().expect("locked_tx").take() {
                    let rx = release_holder_rx
                        .lock()
                        .expect("release_holder_rx")
                        .take()
                        .expect("release_holder_rx");
                    let backend = backend_for_hook.clone();
                    let holder = thread::spawn(move || {
                        let _guard = backend.lock().expect("backend held before commit");
                        let _ = tx.send(());
                        let _ = rx.recv_timeout(Duration::from_secs(5));
                    });
                    *holder_slot_hook.lock().expect("holder_slot") = Some(holder);
                }
            });
        let (entered_tx, entered_rx) = channel::<()>();
        gate.set_after_publish_check(move || {
            let _ = entered_tx.send(());
        });
        let mut manager = fixture.manager;
        let redrawer = thread::spawn(move || {
            let mut view = manager.view.clone();
            let outcome = manager.committer().commit_redraw(
                &mut view,
                PublicationGate {
                    trusted: true,
                    settled: true,
                },
            );
            (manager, outcome)
        });
        locked_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("backend lock must be held before the commit");
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("redraw must pause after the early publish check");
        gate.seal_effect_latch();
        let _ = release_holder_tx.send(());
        if let Some(holder) = holder_slot.lock().expect("holder_slot").take() {
            holder.join().expect("holder");
        }
        let (_manager, outcome) = redrawer.join().expect("redrawer");
        assert!(
            matches!(
                outcome,
                CommitOutcome::Rejected(message) if message.contains("effects are sealed")
            ),
            "a frame whose backend lock was waited on after the early check must be rejected"
        );
        assert!(
            recorded.lock().expect("recorded").is_empty(),
            "a sealed backend write port must publish no frame after the lock is released"
        );
    }

    fn backend_boundary_round(revoke_before_release: bool) -> usize {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth);
        fixture.bind_committer_to_manual_clock();
        fixture
            .manager
            .set_acceptance_probe(Arc::new(|| AcceptanceProbeResult::Pending));
        fixture.manager.start().expect("start");

        fixture.type_text("alice");
        fixture.press(28);
        fixture.type_text("hunter2");
        let target_pixels = fixture.manager.view().extract().render(640, 480);
        let retained = fixture.manager.view();

        fixture.press(28);
        let backend_handle = fixture.engine.lock().expect("engine").backend_handle();
        let (locked_tx, locked_rx) = channel::<()>();
        let (release_holder_tx, release_holder_rx) = channel::<()>();
        let locked_tx = Mutex::new(Some(locked_tx));
        let release_holder_rx = Mutex::new(Some(release_holder_rx));
        let holder_slot: Arc<Mutex<Option<thread::JoinHandle<()>>>> = Arc::new(Mutex::new(None));
        let holder_slot_hook = holder_slot.clone();
        let backend_for_hook = backend_handle.clone();
        fixture
            .manager
            .committer()
            .set_before_frame_rasterize(move || {
                if let Some(tx) = locked_tx.lock().expect("locked_tx").take() {
                    let rx = release_holder_rx
                        .lock()
                        .expect("release_holder_rx")
                        .take()
                        .expect("release_holder_rx");
                    let backend = backend_for_hook.clone();
                    let holder = thread::spawn(move || {
                        let _guard = backend.lock().expect("backend held before commit");
                        let _ = tx.send(());
                        let _ = rx.recv_timeout(Duration::from_secs(5));
                    });
                    *holder_slot_hook.lock().expect("holder_slot") = Some(holder);
                }
            });
        let (ready_tx, ready_rx) = channel::<()>();
        let ready_tx = Mutex::new(Some(ready_tx));
        let (release_submit_tx, release_submit_rx) = channel::<()>();
        let release_submit_rx = Mutex::new(Some(release_submit_rx));
        fixture
            .manager
            .committer()
            .set_before_backend_submit(move || {
                if let Some(tx) = ready_tx.lock().expect("ready_tx").take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = release_submit_rx.lock().expect("release_submit_rx").take() {
                    let _ = rx.recv_timeout(Duration::from_secs(5));
                }
            });

        fixture.recorded_system.lock().expect("recorded").clear();
        let recorded = fixture.recorded_system.clone();
        let clock = fixture.clock.clone();
        let timeout = fixture.manager.config.login_accept_timeout;
        let mut manager = fixture.manager;
        let redrawer = thread::spawn(move || {
            let mut view = manager.view.clone();
            let outcome = manager.committer().commit_redraw(
                &mut view,
                PublicationGate {
                    trusted: true,
                    settled: true,
                },
            );
            (manager, outcome)
        });

        locked_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("backend guard must be held before commit admission");
        ready_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("pixels must be prepared before the backend commit");
        if revoke_before_release {
            // Advance across the original deadline while the backend guard is
            // held and submit admission is paused.
            clock.advance(timeout.as_nanos() as u64);
            assert_eq!(retained.account(), "");
            assert_eq!(retained.secret_len(), 0);
            assert_eq!(retained.challenge(), None);
            assert!(!retained.can_submit());
        }
        let _ = release_holder_tx.send(());
        let _ = release_submit_tx.send(());
        if let Some(holder) = holder_slot.lock().expect("holder_slot").take() {
            holder.join().expect("holder");
        }
        let (_manager, _outcome) = redrawer.join().expect("redrawer");

        let received = recorded.lock().expect("recorded");
        received
            .iter()
            .filter(|(_, _, layers)| {
                layers.iter().any(|layer| {
                    layer.descriptor.kind == TrustedLayerKind::Greeter
                        && layer.pixels == target_pixels
                })
            })
            .count()
    }

    #[test]
    fn backend_commit_boundary_rejects_stale_fillable_frame_while_control_delivers_once() {
        let revoked = backend_boundary_round(true);
        assert_eq!(
            revoked, 0,
            "backend commit boundary must reject stale fillable pixels before submit_system"
        );
        let control = backend_boundary_round(false);
        assert_eq!(
            control, 1,
            "unrevoked control candidate must reach submit_system exactly once"
        );
    }

    #[test]
    fn final_in_lock_clock_sample_decides_deadline_equality_versus_one_ns_before() {
        // Reaching the exact deadline after in-lock preparation and right
        // before the final monotonic clock sample must emit zero
        // authenticating transitions, zero secret deliveries and zero PAM starts.
        {
            let auth = FakeAuth::new(vec![AuthDecision::Success {
                identity: identity("alice"),
                session: None,
            }]);
            let mut fixture = Fixture::new(auth.clone());
            fixture.bind_committer_to_manual_clock();
            fixture
                .manager
                .set_acceptance_probe(Arc::new(|| AcceptanceProbeResult::Accepted));
            fixture.manager.start().expect("start");
            let before_transitions = authenticating_transition_count(&fixture.engine);
            let initial_challenge = fixture
                .engine
                .lock()
                .expect("engine")
                .system()
                .trusted_challenge();
            let timeout = fixture.manager.config.login_accept_timeout;
            let clock = fixture.clock.clone();
            let reached = Arc::new(AtomicBool::new(false));
            let reached_hook = reached.clone();
            fixture
                .manager
                .authority()
                .set_before_commit_final_clock(move || {
                    reached_hook.store(true, Ordering::SeqCst);
                    clock.advance(timeout.as_nanos() as u64);
                });

            submit_credentials(&mut fixture, "alice");
            poll_until(&mut fixture, |fixture| {
                reached.load(Ordering::SeqCst) && fixture.manager.attempt.is_none()
            });

            assert!(reached.load(Ordering::SeqCst));
            assert_eq!(
                authenticating_transition_count(&fixture.engine) - before_transitions,
                0,
                "deadline reached before final in-lock clock sample must emit zero authenticating transitions"
            );
            assert_login_unavailable_form(&fixture);
            assert_ne!(
                fixture
                    .engine
                    .lock()
                    .expect("engine")
                    .system()
                    .trusted_challenge(),
                initial_challenge
            );
            assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
            assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
            assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
        }

        // Control at deadline - 1ns right before the final in-lock clock
        // sample: exactly one authenticating transition, one secret delivery
        // and one PAM start.
        {
            let auth = FakeAuth::new(vec![AuthDecision::Success {
                identity: identity("alice"),
                session: None,
            }]);
            let mut fixture = Fixture::new(auth.clone());
            fixture.bind_committer_to_manual_clock();
            fixture
                .manager
                .set_acceptance_probe(Arc::new(|| AcceptanceProbeResult::Accepted));
            fixture.manager.start().expect("start");
            let before_transitions = authenticating_transition_count(&fixture.engine);
            let timeout = fixture.manager.config.login_accept_timeout;
            let clock = fixture.clock.clone();
            fixture
                .manager
                .authority()
                .set_before_commit_final_clock(move || {
                    clock.advance(timeout.as_nanos() as u64 - 1);
                });

            submit_credentials(&mut fixture, "alice");
            poll_until(&mut fixture, |fixture| {
                fixture.manager.view().phase() == GreeterPhase::Preparing
            });

            assert_eq!(
                authenticating_transition_count(&fixture.engine) - before_transitions,
                1
            );
            assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 1);
            assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 1);
            assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn pre_challenge_negative_cancel_and_immediate_config_failure_emit_zero_auth_transitions() {
        // 1. Pre-challenge complete negative: zero authenticating transitions,
        // zero secret delivery, zero PAM, rotated Greeter input challenge.
        {
            let auth = FakeAuth::new(vec![AuthDecision::Success {
                identity: identity("alice"),
                session: None,
            }]);
            let mut fixture = Fixture::new(auth);
            fixture
                .manager
                .set_acceptance_probe(Arc::new(|| AcceptanceProbeResult::Rejected("denied")));
            fixture.manager.start().expect("start");
            let before_transitions = authenticating_transition_count(&fixture.engine);
            let first = fixture.manager.view().challenge().expect("challenge");
            submit_credentials(&mut fixture, "alice");
            poll_until(&mut fixture, |fixture| {
                fixture.manager.attempt.is_none() && fixture.manager.view().challenge().is_some()
            });
            assert_eq!(
                authenticating_transition_count(&fixture.engine) - before_transitions,
                0
            );
            assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
            assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
            assert_ne!(fixture.manager.view().challenge(), Some(first));
            assert_login_unavailable_form(&fixture);
            fixture.manager.handle_event(&key_event(first, 30));
            assert_eq!(fixture.manager.view().account(), "");
            assert_eq!(fixture.manager.view().secret_len(), 0);
            assert_eq!(
                fixture.engine.lock().expect("engine").system().state(),
                SeatState::Greeter
            );
        }

        // 2. Pre-challenge cancel while acceptance is pending: zero
        // authenticating transitions, zero secret delivery, zero PAM, rotated
        // Greeter input challenge.
        {
            let auth = FakeAuth::new(vec![AuthDecision::Success {
                identity: identity("alice"),
                session: None,
            }]);
            let mut fixture = Fixture::new(auth);
            fixture
                .manager
                .set_acceptance_probe(Arc::new(|| AcceptanceProbeResult::Pending));
            fixture.manager.start().expect("start");
            let before_transitions = authenticating_transition_count(&fixture.engine);
            let first = fixture.manager.view().challenge().expect("challenge");
            submit_credentials(&mut fixture, "alice");
            fixture.press(1);
            poll_until(&mut fixture, |fixture| {
                fixture.manager.attempt.is_none() && fixture.manager.view().challenge().is_some()
            });
            assert_eq!(
                authenticating_transition_count(&fixture.engine) - before_transitions,
                0
            );
            assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
            assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
            assert_ne!(fixture.manager.view().challenge(), Some(first));
            assert_eq!(fixture.manager.view().notice(), GreeterNotice::None);
            assert_eq!(fixture.manager.view().account(), "");
            assert_eq!(fixture.manager.view().secret_len(), 0);
            fixture.manager.handle_event(&key_event(first, 30));
            assert_eq!(fixture.manager.view().account(), "");
            assert_eq!(fixture.manager.view().secret_len(), 0);
            assert_eq!(
                fixture.engine.lock().expect("engine").system().state(),
                SeatState::Greeter
            );
        }

        // 3. Immediate static configuration failure before attempt creation:
        // zero authenticating transitions, zero secret delivery, zero PAM,
        // rotated Greeter input challenge and fresh FormHandle.
        {
            let auth = FakeAuth::new(vec![AuthDecision::Success {
                identity: identity("alice"),
                session: None,
            }]);
            let mut fixture = Fixture::new(auth);
            fixture.manager.config.login_accept_timeout = Duration::ZERO;
            fixture.manager.start().expect("start");
            let before_transitions = authenticating_transition_count(&fixture.engine);
            let first = fixture.manager.view().challenge().expect("challenge");
            let first_handle = fixture.manager.form_handle();
            submit_credentials(&mut fixture, "alice");
            assert_eq!(
                authenticating_transition_count(&fixture.engine) - before_transitions,
                0
            );
            assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
            assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
            assert_ne!(fixture.manager.view().challenge(), Some(first));
            assert_ne!(fixture.manager.form_handle(), first_handle);
            assert_login_unavailable_form(&fixture);
            assert_eq!(
                fixture.engine.lock().expect("engine").system().state(),
                SeatState::Greeter
            );
        }
    }

    struct PreChallengeRound {
        fixture: Fixture,
        accepted: Arc<AtomicBool>,
        before_transitions: usize,
        retained: FormView,
        old_challenge: GreeterChallenge,
        old_handle: crate::revocation::FormHandle,
        old_engine_challenge: Option<(u64, u32)>,
    }

    fn prepare_pre_challenge_round(kind: &'static str) -> PreChallengeRound {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        fixture.bind_committer_to_manual_clock();
        let config_swapped = Arc::new(AtomicBool::new(false));
        let swapped_flag = config_swapped.clone();
        if kind == "config_swap" {
            let calls = Arc::new(AtomicUsize::new(0));
            let calls_in_source = calls.clone();
            fixture
                .manager
                .set_submission_config_source(Arc::new(move || {
                    let call = calls_in_source.fetch_add(1, Ordering::SeqCst);
                    if call == 0 {
                        swapped_flag.store(false, Ordering::SeqCst);
                        Some(submission_config("gen-1", Duration::from_secs(5)))
                    } else {
                        swapped_flag.store(true, Ordering::SeqCst);
                        Some(submission_config("gen-2", Duration::from_secs(5)))
                    }
                }));
        }
        let timeout = fixture.manager.config.login_accept_timeout;
        let accepted = Arc::new(AtomicBool::new(false));
        let accepted_flag = accepted.clone();
        fixture.manager.set_acceptance_probe(Arc::new(move || {
            if accepted_flag.load(Ordering::SeqCst) {
                AcceptanceProbeResult::Accepted
            } else {
                AcceptanceProbeResult::Pending
            }
        }));
        fixture.manager.start().expect("start");
        let before_transitions = authenticating_transition_count(&fixture.engine);
        let retained = fixture.manager.view();
        let old_challenge = retained.challenge().expect("challenge");
        let old_handle = fixture.manager.form_handle();
        let old_engine_challenge = fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .trusted_challenge();

        if kind == "config_swap" {
            let (revoked_tx, revoked_rx) = channel::<()>();
            let revoked_tx = Mutex::new(Some(revoked_tx));
            fixture.manager.set_on_acceptance_revoked(move || {
                if let Some(tx) = revoked_tx.lock().expect("revoked_tx").take() {
                    let _ = tx.send(());
                }
            });
            submit_credentials(&mut fixture, "alice");
            revoked_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("config generation change must revoke before any challenge issuance");
            assert!(config_swapped.load(Ordering::SeqCst));
            assert_eq!(retained.challenge(), None);
        } else {
            submit_credentials(&mut fixture, "alice");
            fixture.clock.advance(timeout.as_nanos() as u64);
        }
        PreChallengeRound {
            fixture,
            accepted,
            before_transitions,
            retained,
            old_challenge,
            old_handle,
            old_engine_challenge,
        }
    }

    fn assert_pre_challenge_positive_control(round: &mut PreChallengeRound, kind: &'static str) {
        let fixture = &mut round.fixture;
        let before_transitions = round.before_transitions;
        round.accepted.store(true, Ordering::SeqCst);
        let engine_route = fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .trusted_challenge()
            .expect("fresh Engine route");
        let route = GreeterChallenge {
            id: engine_route.0,
            generation: engine_route.1,
        };
        let account = format!("user{}", engine_route.1);
        fixture.type_text_tagged(route, &account);
        assert_eq!(
            fixture.manager.view().account(),
            account,
            "{kind}: typing on the Engine-issued route must fill the new account field"
        );
        fixture.press_tagged(route, 28);
        fixture.type_text_tagged(route, "hunter2");
        assert_eq!(
            authenticating_transition_count(&fixture.engine) - before_transitions,
            0,
            "{kind}: typing must not start authentication before active submission"
        );
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0, "{kind}");
        assert_eq!(
            fixture.auth.credential_effects.load(Ordering::SeqCst),
            0,
            "{kind}"
        );
        fixture.press_tagged(route, 28);
        poll_until(fixture, |fixture| {
            fixture.auth.starts.load(Ordering::SeqCst) == 1
        });
        poll_until(fixture, |fixture| {
            fixture.auth.credential_effects.load(Ordering::SeqCst) == 1
                && fixture.auth.session_effects.load(Ordering::SeqCst) == 1
        });
        assert_eq!(
            authenticating_transition_count(&fixture.engine) - before_transitions,
            1,
            "{kind}: active submission must enter authenticating once"
        );
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 1, "{kind}");
        assert_eq!(
            fixture.auth.credential_effects.load(Ordering::SeqCst),
            1,
            "{kind}"
        );
        assert_eq!(
            fixture.auth.session_effects.load(Ordering::SeqCst),
            1,
            "{kind}"
        );
        assert_eq!(
            fixture.auth.seen.lock().expect("seen").last().cloned(),
            Some(account),
            "{kind}: PAM must receive the account synthesized from the new route"
        );
    }

    #[test]
    fn pre_challenge_expiry_and_config_swap_recover_before_queued_input() {
        for kind in ["expiry", "config_swap"] {
            let mut round = prepare_pre_challenge_round(kind);
            let fixture = &mut round.fixture;

            // Queue an old-generation key before poll(): recovery must rotate
            // the input generation before the event is consumed.
            fixture
                .trusted
                .lock()
                .expect("trusted")
                .push(key_event(round.old_challenge, 48));
            fixture.manager.poll();

            assert!(fixture.manager.attempt.is_none(), "{kind}");
            assert_ne!(
                fixture.manager.form_handle(),
                round.old_handle,
                "{kind}: recovery must install a new FormHandle"
            );
            assert_eq!(
                fixture.manager.view().account(),
                "",
                "{kind}: consuming a queued old challenge key must leave the field empty"
            );
            assert_eq!(fixture.manager.view().secret_len(), 0, "{kind}");
            assert_ne!(
                fixture.manager.view().challenge(),
                Some(round.old_challenge),
                "{kind}: recovery must issue a fresh Greeter input challenge"
            );
            assert_login_unavailable_form(fixture);
            assert_ne!(
                fixture
                    .engine
                    .lock()
                    .expect("engine")
                    .system()
                    .trusted_challenge(),
                round.old_engine_challenge,
                "{kind}: recovery must rotate the Engine form input challenge"
            );
            // The retained handle remains sealed and never follows the new generation.
            assert_eq!(round.retained.account(), "", "{kind}");
            assert_eq!(round.retained.secret_len(), 0, "{kind}");
            assert_eq!(round.retained.challenge(), None, "{kind}");
            assert!(!round.retained.can_submit(), "{kind}");
            assert!(!round.retained.type_char('z'), "{kind}");
            assert!(
                round.retained.submit(round.old_challenge).is_none(),
                "{kind}"
            );
            assert_eq!(
                authenticating_transition_count(&fixture.engine) - round.before_transitions,
                0,
                "{kind}: recovery must emit zero authenticating transitions"
            );
            assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0, "{kind}");
            assert_eq!(
                fixture.auth.credential_effects.load(Ordering::SeqCst),
                0,
                "{kind}"
            );
            assert_eq!(
                fixture.auth.session_effects.load(Ordering::SeqCst),
                0,
                "{kind}"
            );
            assert_eq!(
                fixture.engine.lock().expect("engine").system().state(),
                SeatState::Greeter,
                "{kind}"
            );

            // Positive control: after recovery, the new generation accepts an
            // active submission and delivers the synthesized account typed on
            // the route the Engine actually issued, not one read back from the
            // form under test.
            assert_pre_challenge_positive_control(&mut round, kind);
        }
    }

    #[test]
    fn pre_challenge_expiry_and_config_swap_recovery_accepts_active_submission() {
        for kind in ["expiry", "config_swap"] {
            let mut round = prepare_pre_challenge_round(kind);
            round.fixture.manager.poll();
            assert_pre_challenge_positive_control(&mut round, kind);
        }
    }

    #[test]
    fn immediate_config_failure_while_engine_is_held_recovers_after_release() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth.clone());
        fixture.manager.config.login_accept_timeout = Duration::ZERO;
        fixture.manager.start().expect("start");
        let before_transitions = authenticating_transition_count(&fixture.engine);
        let mut retained = fixture.manager.view();
        let old_challenge = retained.challenge().expect("challenge");
        let old_handle = fixture.manager.form_handle();

        let engine_for_holder = fixture.engine.clone();
        let (acquired_tx, acquired_rx) = channel::<()>();
        let (release_tx, release_rx) = channel::<()>();
        let holder = thread::spawn(move || {
            let _guard = engine_for_holder.lock().expect("engine held");
            let _ = acquired_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
        });
        acquired_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("holder acquired the Engine lock");

        submit_credentials(&mut fixture, "alice");
        assert!(fixture.manager.attempt.is_none());
        assert_eq!(fixture.manager.form_handle(), old_handle);
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Unavailable);
        assert_eq!(fixture.manager.view().account(), "");
        assert_eq!(fixture.manager.view().secret_len(), 0);
        assert_eq!(fixture.manager.view().challenge(), None);
        assert!(!fixture.manager.view().can_submit());
        assert_eq!(retained.account(), "");
        assert_eq!(retained.secret_len(), 0);
        assert_eq!(retained.challenge(), None);
        assert!(!retained.can_submit());
        assert!(!retained.type_char('z'));
        assert!(retained.submit(old_challenge).is_none());

        fixture.manager.poll();
        assert_eq!(fixture.manager.form_handle(), old_handle);
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Unavailable);
        assert_eq!(fixture.manager.view().challenge(), None);
        assert_eq!(fixture.manager.view().account(), "");

        fixture.manager.handle_event(&key_event(old_challenge, 48));
        assert_eq!(fixture.manager.view().account(), "");
        fixture
            .trusted
            .lock()
            .expect("trusted")
            .push(key_event(old_challenge, 49));
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);

        let _ = release_tx.send(());
        holder.join().expect("holder");
        fixture.manager.poll();

        assert!(fixture.manager.attempt.is_none());
        assert_ne!(fixture.manager.form_handle(), old_handle);
        assert_ne!(fixture.manager.view().challenge(), Some(old_challenge));
        assert_eq!(
            fixture.manager.view().account(),
            "",
            "the queued old-challenge key must not write to the recovered form"
        );
        assert_login_unavailable_form(&fixture);
        assert_eq!(retained.account(), "");
        assert_eq!(retained.secret_len(), 0);
        assert_eq!(retained.challenge(), None);
        assert!(!retained.can_submit());
        assert_eq!(
            authenticating_transition_count(&fixture.engine) - before_transitions,
            0
        );
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);

        fixture.manager.config.login_accept_timeout = Duration::from_secs(5);
        fixture
            .manager
            .set_acceptance_probe(Arc::new(|| AcceptanceProbeResult::Accepted));
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |fixture| {
            fixture.auth.starts.load(Ordering::SeqCst) == 1
                && fixture.auth.credential_effects.load(Ordering::SeqCst) == 1
        });
        assert_eq!(
            authenticating_transition_count(&fixture.engine) - before_transitions,
            1
        );
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 1);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 1);
    }

    struct ExpiryPendingFixture {
        fixture: Fixture,
        retained: FormView,
        old_challenge: GreeterChallenge,
        old_handle: crate::revocation::FormHandle,
        before_transitions: usize,
        old_engine_challenge: Option<(u64, u32)>,
    }

    /// Seal a pre-challenge Login form via the real monotonic deadline while
    /// the Engine guard is held, so the pending recovery intent cannot be
    /// consumed yet, then Pause the Seat with that intent still recorded.
    fn expiry_pending_paused_fixture() -> ExpiryPendingFixture {
        let auth = FakeAuth::new(vec![
            AuthDecision::Success {
                identity: identity("alice"),
                session: None,
            },
            AuthDecision::Success {
                identity: identity("alice"),
                session: None,
            },
        ]);
        let mut fixture = Fixture::new(auth);
        fixture.bind_committer_to_manual_clock();
        fixture
            .manager
            .set_acceptance_probe(Arc::new(|| AcceptanceProbeResult::Pending));
        fixture.manager.start().expect("start");
        let before_transitions = authenticating_transition_count(&fixture.engine);
        let retained = fixture.manager.view();
        let old_challenge = retained.challenge().expect("initial challenge");
        let old_handle = fixture.manager.form_handle();
        let old_engine_challenge = fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .trusted_challenge();

        let engine_for_holder = fixture.engine.clone();
        let (acquired_tx, acquired_rx) = channel::<()>();
        let (release_tx, release_rx) = channel::<()>();
        let holder = thread::spawn(move || {
            let _guard = engine_for_holder.lock().expect("engine held");
            let _ = acquired_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
        });
        acquired_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("holder acquired the Engine lock");

        submit_credentials(&mut fixture, "alice");
        let timeout = fixture.manager.config.login_accept_timeout;
        fixture.clock.advance(timeout.as_nanos() as u64);
        fixture.manager.poll();

        let _ = release_tx.send(());
        holder.join().expect("holder");
        assert!(fixture.manager.attempt.is_none());
        assert!(fixture.authority.has_pending_recovery());
        assert_eq!(retained.account(), "");
        assert_eq!(retained.secret_len(), 0);
        assert_eq!(retained.challenge(), None);
        assert!(!retained.can_submit());

        fixture.pause();
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Paused
        );
        ExpiryPendingFixture {
            fixture,
            retained,
            old_challenge,
            old_handle,
            before_transitions,
            old_engine_challenge,
        }
    }

    struct ImmediateFailurePending {
        fixture: Fixture,
        retained: FormView,
        old_challenge: GreeterChallenge,
        old_handle: crate::revocation::FormHandle,
        old_engine_challenge: Option<(u64, u32)>,
        release: Sender<()>,
        holder: thread::JoinHandle<()>,
    }

    /// Trigger an immediate pre-attempt configuration failure while the real
    /// Engine guard is held, leaving the old form sealed with a pending
    /// recovery intent.
    fn immediate_failure_with_engine_held() -> ImmediateFailurePending {
        let auth = FakeAuth::new(vec![
            AuthDecision::Success {
                identity: identity("alice"),
                session: None,
            },
            AuthDecision::Success {
                identity: identity("alice"),
                session: None,
            },
        ]);
        let mut fixture = Fixture::new(auth);
        fixture.manager.config.login_accept_timeout = Duration::ZERO;
        fixture.manager.start().expect("start");
        let retained = fixture.manager.view();
        let old_challenge = retained.challenge().expect("initial challenge");
        let old_handle = fixture.manager.form_handle();
        let old_engine_challenge = fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .trusted_challenge();

        let engine_for_holder = fixture.engine.clone();
        let (acquired_tx, acquired_rx) = channel::<()>();
        let (release_tx, release_rx) = channel::<()>();
        let holder = thread::spawn(move || {
            let _guard = engine_for_holder.lock().expect("engine held");
            let _ = acquired_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
        });
        acquired_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("holder acquired the Engine lock");

        submit_credentials(&mut fixture, "alice");
        assert!(fixture.manager.attempt.is_none());
        assert!(fixture.authority.has_pending_recovery());
        assert_eq!(retained.account(), "");
        assert_eq!(retained.challenge(), None);
        ImmediateFailurePending {
            fixture,
            retained,
            old_challenge,
            old_handle,
            old_engine_challenge,
            release: release_tx,
            holder,
        }
    }

    #[test]
    fn pending_recovery_after_pause_resumes_through_a_proven_device_generation() {
        let ExpiryPendingFixture {
            mut fixture,
            retained,
            old_challenge,
            old_handle,
            before_transitions,
            old_engine_challenge,
        } = expiry_pending_paused_fixture();

        fixture
            .trusted
            .lock()
            .expect("trusted")
            .push(key_event(old_challenge, 48));
        fixture.queue_resume(true, 0);
        fixture.manager.poll();

        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Greeter,
            "a proven device resume must replace the paused pending intent and publish the Greeter"
        );
        assert_login_unavailable_form(&fixture);
        let view = fixture.manager.view();
        assert_eq!(view.account(), "");
        assert_eq!(view.secret_len(), 0);
        assert_eq!(view.step(), GreeterStep::Account);
        let new_challenge = view.challenge().expect("fresh Greeter challenge");
        let engine_challenge = fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .trusted_challenge();
        assert_eq!(
            engine_challenge,
            Some((new_challenge.id, new_challenge.generation))
        );
        assert_ne!(engine_challenge, old_engine_challenge);
        assert_ne!(fixture.manager.form_handle(), old_handle);
        assert_eq!(retained.account(), "");
        assert_eq!(retained.secret_len(), 0);
        assert_eq!(retained.challenge(), None);
        assert!(!retained.can_submit());
        assert_eq!(
            authenticating_transition_count(&fixture.engine) - before_transitions,
            0
        );
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn pending_recovery_after_pause_refuses_missing_proof_and_rejected_safe_frame() {
        {
            let ExpiryPendingFixture { mut fixture, .. } = expiry_pending_paused_fixture();
            fixture.queue_resume(false, 0);
            fixture.manager.poll();
            let state = fixture.engine.lock().expect("engine").system().state();
            assert_ne!(state, SeatState::Greeter);
            let view = fixture.manager.view();
            assert_eq!(view.phase(), GreeterPhase::Unavailable);
            assert_eq!(view.challenge(), None);
            assert!(!view.can_submit());
            assert_eq!(view.account(), "");
            assert!(fixture.authority.has_pending_recovery());
            assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        }
        {
            let ExpiryPendingFixture { mut fixture, .. } = expiry_pending_paused_fixture();
            // The command's own failed commit and the same poll's accepted-ticket
            // retry each use one synchronous pair (initial attempt + retry), so
            // both pairs must be rejected for the safe surface to stay closed.
            fixture.reject_next_submission();
            fixture.reject_next_submission();
            fixture.reject_next_submission();
            fixture.reject_next_submission();
            fixture.queue_resume(true, 0);
            fixture.manager.poll();
            let state = fixture.engine.lock().expect("engine").system().state();
            assert_ne!(state, SeatState::Greeter);
            let view = fixture.manager.view();
            assert_eq!(view.phase(), GreeterPhase::Unavailable);
            assert_eq!(view.challenge(), None);
            assert!(!view.can_submit());
            assert_eq!(view.account(), "");
            assert!(fixture.authority.has_pending_recovery());
            assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        }
    }

    #[test]
    fn pending_recovery_resume_waits_for_close_to_return() {
        let ExpiryPendingFixture {
            mut fixture,
            old_challenge,
            ..
        } = expiry_pending_paused_fixture();
        let (gate, finished_rx, close_handle) = hold_close(&fixture);
        fixture
            .trusted
            .lock()
            .expect("trusted")
            .push(key_event(old_challenge, 48));
        fixture.queue_resume(true, 0);
        fixture.manager.poll();

        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Paused,
            "a valid resume ticket must not publish the Greeter before the close returns"
        );
        assert!(fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .lifecycle()
            .pending_resume_generation()
            .is_some());
        let view = fixture.manager.view();
        assert_eq!(view.phase(), GreeterPhase::Unavailable);
        assert_eq!(view.challenge(), None);
        assert_eq!(view.account(), "");
        assert!(!view.can_submit());
        assert!(fixture.authority.has_pending_recovery());

        release_held_close(gate, finished_rx, close_handle);
        poll_until(&mut fixture, |fixture| {
            fixture.engine.lock().expect("engine").system().state() == SeatState::Greeter
                && fixture.manager.view().phase() == GreeterPhase::Ready
        });
        assert_eq!(fixture.manager.view().account(), "");
        assert_login_unavailable_form(&fixture);
        assert_eq!(
            fixture
                .engine
                .lock()
                .expect("engine")
                .system()
                .lifecycle()
                .pending_resume_generation(),
            None
        );
        assert!(!fixture.authority.has_pending_recovery());
    }

    #[test]
    fn pending_recovery_resume_rejects_a_superseded_ticket_without_opening_a_form() {
        let ExpiryPendingFixture { mut fixture, .. } = expiry_pending_paused_fixture();
        let (gate, finished_rx, close_handle) = hold_close(&fixture);
        fixture.queue_resume(true, 0);
        fixture.manager.poll();
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Paused
        );
        assert!(fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .lifecycle()
            .pending_resume_generation()
            .is_some());

        // A second stop withdraws the accepted ticket while the close still
        // blocks publication; the same device generation then becomes stale.
        fixture
            .engine
            .lock()
            .expect("engine")
            .system_mut()
            .suspend();
        release_held_close(gate, finished_rx, close_handle);
        fixture.manager.poll();
        assert_eq!(
            fixture
                .engine
                .lock()
                .expect("engine")
                .system()
                .lifecycle()
                .pending_resume_generation(),
            None
        );
        fixture.queue_resume(true, 1);
        fixture.manager.poll();

        let state = fixture.engine.lock().expect("engine").system().state();
        assert_ne!(state, SeatState::Greeter);
        let view = fixture.manager.view();
        assert_eq!(view.phase(), GreeterPhase::Unavailable);
        assert_eq!(view.challenge(), None);
        assert!(!view.can_submit());
        assert_eq!(view.account(), "");
        assert!(fixture.authority.has_pending_recovery());
    }

    #[test]
    fn replacement_display_manager_takes_over_pending_form_and_rotates_before_typing() {
        let ImmediateFailurePending {
            fixture,
            retained,
            old_challenge,
            old_handle,
            old_engine_challenge,
            release,
            holder,
        } = immediate_failure_with_engine_held();

        // Replace the display manager while the Engine guard is still held.
        // The new instance must adopt the sealed form rather than overwrite
        // it with a fresh fillable generation.
        let mut fixture = fixture.replacement();
        assert_eq!(retained.account(), "");
        assert_eq!(retained.secret_len(), 0);
        assert_eq!(retained.challenge(), None);
        assert!(!retained.can_submit());

        let _ = release.send(());
        holder.join().expect("holder");
        fixture
            .trusted
            .lock()
            .expect("trusted")
            .push(key_event(old_challenge, 48));
        fixture.manager.start().expect("start");
        fixture.manager.poll();

        assert_eq!(
            fixture.manager.view().account(),
            "",
            "consuming an old-generation key must leave the replacement form account empty"
        );
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Ready);
        assert_login_unavailable_form(&fixture);
        assert_ne!(fixture.manager.form_handle(), old_handle);
        let new_challenge = fixture
            .manager
            .view()
            .challenge()
            .expect("fresh Greeter challenge");
        let engine_challenge = fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .trusted_challenge();
        assert_eq!(
            engine_challenge,
            Some((new_challenge.id, new_challenge.generation))
        );
        assert_ne!(engine_challenge, old_engine_challenge);
        assert!(!fixture.authority.has_pending_recovery());
        assert_eq!(authenticating_transition_count(&fixture.engine), 0);
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);

        let route = GreeterChallenge {
            id: new_challenge.id,
            generation: new_challenge.generation,
        };
        submit_credentials_tagged(&mut fixture, route, "alice");
        poll_until(&mut fixture, |fixture| {
            fixture.auth.starts.load(Ordering::SeqCst) == 1
                && fixture.auth.credential_effects.load(Ordering::SeqCst) == 1
        });
        assert_eq!(authenticating_transition_count(&fixture.engine), 1);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn replacement_display_manager_keeps_pending_form_closed_until_outstanding_close_returns() {
        let ImmediateFailurePending {
            fixture,
            old_challenge,
            release,
            holder,
            ..
        } = immediate_failure_with_engine_held();
        let mut fixture = fixture.replacement();
        let _ = release.send(());
        holder.join().expect("holder");

        let (gate, finished_rx, close_handle) = hold_close(&fixture);
        fixture
            .trusted
            .lock()
            .expect("trusted")
            .push(key_event(old_challenge, 48));
        fixture.manager.start().expect("start");
        fixture.manager.poll();

        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Unavailable);
        assert_eq!(fixture.manager.view().challenge(), None);
        assert!(!fixture.manager.view().can_submit());
        assert_eq!(fixture.manager.view().account(), "");
        assert!(fixture.authority.has_pending_recovery());
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Greeter
        );

        release_held_close(gate, finished_rx, close_handle);
        poll_until(&mut fixture, |fixture| {
            fixture.manager.view().phase() == GreeterPhase::Ready
        });
        assert_eq!(fixture.manager.view().account(), "");
        assert_login_unavailable_form(&fixture);
        assert!(!fixture.authority.has_pending_recovery());
    }

    fn pending_recovery_safe_pixels() -> OwnedSurface {
        let mut view = GreeterView::new(false, false);
        view.set_unavailable();
        view.render(640, 480)
    }

    fn pending_recovery_target_pixels(cancelled: bool) -> OwnedSurface {
        let mut view = GreeterView::new(false, false);
        view.set_purpose(GreeterPurpose::Login);
        if cancelled {
            assert!(view.cancel());
        } else {
            view.show_login_unavailable();
        }
        view.render(640, 480)
    }

    #[test]
    fn accepted_resume_ticket_is_discovered_across_display_manager_takeover() {
        let ExpiryPendingFixture {
            mut fixture,
            old_challenge,
            old_handle,
            before_transitions,
            ..
        } = expiry_pending_paused_fixture();
        fixture.script().arm(
            pending_recovery_safe_pixels(),
            pending_recovery_target_pixels(false),
        );
        let (gate, finished_rx, close_handle) = hold_close(&fixture);
        fixture.queue_key(old_challenge, 48);
        fixture.queue_resume(true, 0);
        fixture.manager.poll();

        // The ticket is adopted and the closed safe surface has reached the
        // backend while the close still blocks publication.
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Paused
        );
        assert_eq!(fixture.script().safe_received.load(Ordering::SeqCst), 1);
        assert!(fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .lifecycle()
            .pending_resume_generation()
            .is_some());
        let retained = fixture.manager.view();
        assert_eq!(retained.account(), "");
        assert_eq!(retained.secret_len(), 0);
        assert_eq!(retained.challenge(), None);
        assert!(!retained.can_submit());

        // Replace the display manager while the same Engine and authority
        // still hold the accepted ticket and the sealed intent.
        fixture = fixture.replacement();
        fixture.manager.start().expect("replacement start");
        fixture.manager.poll();
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Paused,
            "a replacement must not open a form before the close returns"
        );
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Unavailable);
        assert_eq!(fixture.manager.view().challenge(), None);
        assert_eq!(fixture.manager.view().account(), "");
        assert!(!fixture.manager.view().can_submit());
        assert!(fixture.authority.has_pending_recovery());
        assert_eq!(retained.account(), "");
        assert_eq!(retained.secret_len(), 0);
        assert_eq!(retained.challenge(), None);
        assert!(!retained.can_submit());

        release_held_close(gate, finished_rx, close_handle);
        // No second Resume command is sent: the replacement discovers the
        // accepted ticket in the Engine and finishes it.
        poll_until(&mut fixture, |fixture| {
            fixture.engine.lock().expect("engine").system().state() == SeatState::Greeter
                && fixture.manager.view().phase() == GreeterPhase::Ready
        });
        assert_eq!(
            fixture.script().enables.load(Ordering::SeqCst),
            1,
            "consuming an accepted ticket must not enable or reprobe the device again"
        );
        assert_eq!(fixture.manager.view().account(), "");
        assert_login_unavailable_form(&fixture);
        assert_ne!(fixture.manager.form_handle(), old_handle);
        assert!(!fixture.authority.has_pending_recovery());
        assert_eq!(retained.account(), "");
        assert_eq!(retained.secret_len(), 0);
        assert_eq!(retained.challenge(), None);
        assert!(!retained.can_submit());
        assert_eq!(
            authenticating_transition_count(&fixture.engine) - before_transitions,
            0
        );
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);

        // Engine-issued route: real queued input, old keys carry no effect.
        let engine_route = fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .trusted_challenge()
            .expect("Engine-issued route");
        let new_route = GreeterChallenge {
            id: engine_route.0,
            generation: engine_route.1,
        };
        fixture.queue_key(old_challenge, 30);
        fixture.queue_text(new_route, "alice");
        fixture.manager.poll();
        assert_eq!(
            fixture.manager.view().account(),
            "alice",
            "the Engine-issued route must accept queued input while the old generation does not"
        );
        assert_eq!(fixture.manager.view().secret_len(), 0);
        assert_eq!(
            authenticating_transition_count(&fixture.engine) - before_transitions,
            0
        );
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);

        fixture
            .manager
            .set_acceptance_probe(Arc::new(|| AcceptanceProbeResult::Accepted));
        fixture.queue_key(new_route, 28);
        fixture.queue_text(new_route, "hunter2");
        fixture.queue_key(new_route, 28);
        fixture.manager.poll();
        poll_until(&mut fixture, |fixture| {
            fixture.auth.starts.load(Ordering::SeqCst) == 1
                && fixture.auth.credential_effects.load(Ordering::SeqCst) == 1
        });
        assert_eq!(
            authenticating_transition_count(&fixture.engine) - before_transitions,
            1
        );
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 1);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 1);
        assert_eq!(
            fixture
                .auth
                .seen
                .lock()
                .expect("seen")
                .last()
                .map(String::as_str),
            Some("alice")
        );
    }

    #[test]
    fn pending_resume_target_must_be_admitted_before_the_ticket_is_consumed() {
        let ExpiryPendingFixture {
            mut fixture,
            before_transitions,
            ..
        } = expiry_pending_paused_fixture();
        fixture.script().arm(
            pending_recovery_safe_pixels(),
            pending_recovery_target_pixels(false),
        );
        fixture.script().reject_target.store(true, Ordering::SeqCst);
        fixture.queue_resume(true, 0);
        fixture.manager.poll();

        assert_eq!(fixture.script().safe_received.load(Ordering::SeqCst), 2);
        let rejected_before = fixture.script().target_rejected.load(Ordering::SeqCst);
        assert!(
            rejected_before >= 2,
            "the synchronous retry must re-attempt the pending target"
        );
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Paused,
            "a rejected target frame must not consume the ticket or open a form"
        );
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Unavailable);
        assert_eq!(fixture.manager.view().challenge(), None);
        assert_eq!(fixture.manager.view().account(), "");
        assert_eq!(fixture.manager.view().secret_len(), 0);
        assert!(!fixture.manager.view().can_submit());
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.credential_effects.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.auth.session_effects.load(Ordering::SeqCst), 0);
        assert_eq!(
            authenticating_transition_count(&fixture.engine) - before_transitions,
            0
        );

        // The target keeps being rejected until the external check finishes;
        // no poll in that interval may open the form.
        fixture.manager.poll();
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Paused
        );
        assert!(
            fixture.script().target_rejected.load(Ordering::SeqCst) > rejected_before,
            "the target keeps being rejected until the external check finishes"
        );
        assert_eq!(fixture.manager.view().challenge(), None);
        assert!(fixture.authority.has_pending_recovery());
        let received_before = fixture.script().target_received.load(Ordering::SeqCst);

        // Releasing the backend lets the same pending ticket present the
        // target without a new Resume command.
        fixture
            .script()
            .reject_target
            .store(false, Ordering::SeqCst);
        fixture.manager.poll();
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Greeter
        );
        assert_login_unavailable_form(&fixture);
        assert!(
            fixture.script().target_received.load(Ordering::SeqCst) > received_before,
            "the clean target frame must reach the backend without a second Resume"
        );
        assert!(!fixture.authority.has_pending_recovery());
        assert_eq!(
            authenticating_transition_count(&fixture.engine) - before_transitions,
            0
        );
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn rejected_safe_surface_and_uncertain_target_keep_the_pending_ticket_closed() {
        // A rejected proof-A safe surface leaves the ticket and intent frozen.
        {
            let ExpiryPendingFixture { mut fixture, .. } = expiry_pending_paused_fixture();
            fixture.script().arm(
                pending_recovery_safe_pixels(),
                pending_recovery_target_pixels(false),
            );
            fixture.script().reject_safe.store(true, Ordering::SeqCst);
            fixture.queue_resume(true, 0);
            fixture.manager.poll();
            assert_eq!(
                fixture.engine.lock().expect("engine").system().state(),
                SeatState::Paused
            );
            let rejected_safe_before = fixture.script().safe_rejected.load(Ordering::SeqCst);
            assert!(
                rejected_safe_before >= 2,
                "the safe surface must be rejected on both synchronous attempts"
            );
            assert_eq!(fixture.script().target_received.load(Ordering::SeqCst), 0);
            assert_eq!(fixture.manager.view().phase(), GreeterPhase::Unavailable);
            assert_eq!(fixture.manager.view().challenge(), None);
            assert!(fixture.authority.has_pending_recovery());
            assert!(fixture
                .engine
                .lock()
                .expect("engine")
                .system()
                .lifecycle()
                .pending_resume_generation()
                .is_some());

            // Still rejecting: no proof B attempt occurs while proof A is not
            // established.
            fixture.manager.poll();
            assert_eq!(
                fixture.engine.lock().expect("engine").system().state(),
                SeatState::Paused
            );
            assert!(
                fixture.script().safe_rejected.load(Ordering::SeqCst) > rejected_safe_before,
                "the safe surface keeps being rejected while the backend is closed"
            );
            assert_eq!(fixture.script().target_received.load(Ordering::SeqCst), 0);

            fixture.script().reject_safe.store(false, Ordering::SeqCst);
            fixture.manager.poll();
            assert_eq!(
                fixture.engine.lock().expect("engine").system().state(),
                SeatState::Greeter
            );
            assert_eq!(fixture.script().target_received.load(Ordering::SeqCst), 1);
            assert_login_unavailable_form(&fixture);
            assert!(!fixture.authority.has_pending_recovery());
        }

        // A commit with unknown outcome quarantines the output and never
        // opens the form.
        {
            let ExpiryPendingFixture { mut fixture, .. } = expiry_pending_paused_fixture();
            fixture.script().arm(
                pending_recovery_safe_pixels(),
                pending_recovery_target_pixels(false),
            );
            fixture
                .script()
                .uncertain_target
                .store(true, Ordering::SeqCst);
            fixture.queue_resume(true, 0);
            fixture.manager.poll();
            assert_eq!(
                fixture.engine.lock().expect("engine").system().state(),
                SeatState::Quarantined
            );
            assert_eq!(fixture.manager.view().phase(), GreeterPhase::Unavailable);
            assert_eq!(fixture.manager.view().challenge(), None);
            assert_eq!(fixture.script().target_received.load(Ordering::SeqCst), 1);
            assert!(fixture.authority.has_pending_recovery());

            // The old proof is not reused: the quarantined seat stays closed.
            fixture.manager.poll();
            assert_eq!(
                fixture.engine.lock().expect("engine").system().state(),
                SeatState::Quarantined
            );
            assert_eq!(fixture.manager.view().phase(), GreeterPhase::Unavailable);
            assert_eq!(fixture.manager.view().challenge(), None);
            assert_eq!(fixture.script().target_received.load(Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn pending_recovery_without_an_accepted_ticket_stays_closed() {
        let ExpiryPendingFixture {
            mut fixture,
            old_challenge,
            ..
        } = expiry_pending_paused_fixture();
        fixture.queue_key(old_challenge, 48);
        fixture.manager.poll();
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Paused
        );
        assert_eq!(
            fixture
                .engine
                .lock()
                .expect("engine")
                .system()
                .lifecycle()
                .pending_resume_generation(),
            None
        );
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Unavailable);
        assert_eq!(fixture.manager.view().challenge(), None);
        assert_eq!(fixture.manager.view().account(), "");
        assert!(!fixture.manager.view().can_submit());
        assert!(fixture.authority.has_pending_recovery());
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
    }

    struct TestHistory {
        root: PathBuf,
        handle: crate::account_authority::AccountAuthorityHandle,
        history: Arc<AccountHistoryRuntime>,
    }

    impl Drop for TestHistory {
        fn drop(&mut self) {
            self.handle.stop();
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn history_deployment_config(service_uid: u32) -> crate::deployment::DeploymentConfig {
        let value = serde_json::json!({
            "generation": "gen-1",
            "anchor_executable": "/usr/local/bin/seatloomd",
            "anchor_entry": "session-bootstrap",
            "user_session_entry": "/usr/libexec/luwe-session",
            "domain_host_executable": "/usr/libexec/seatloom-domain-host",
            "domain_host_display_min": 100,
            "domain_host_display_max": 999,
            "domain_host_attach_timeout_ms": 5000,
            "domain_host_stop_timeout_ms": 2000,
            "seat_unit_template": "seatloom-session-anchor@%i.service",
            "service_account": "seatloom",
            "service_uid": service_uid,
            "greeter_pam_service": "seatloom-greeter",
            "user_pam_service": "seatloom",
            "user_pam_runtime_view": {
                "library": {"path": "/usr/lib/libpam.so.0", "sha256": "0000000000000000000000000000000000000000000000000000000000000000"},
                "service_policy": {"path": "/etc/pam.d/seatloom", "sha256": "1111111111111111111111111111111111111111111111111111111111111111"},
                "included_policies": [],
                "modules": [
                    {"path": "/usr/lib/security/pam_unix.so", "sha256": "2222222222222222222222222222222222222222222222222222222222222222"}
                ]
            },
            "greeter_pam_runtime_view": {
                "library": {"path": "/usr/lib/libpam.so.0", "sha256": "0000000000000000000000000000000000000000000000000000000000000000"},
                "service_policy": {"path": "/etc/pam.d/seatloom-greeter", "sha256": "1111111111111111111111111111111111111111111111111111111111111111"},
                "included_policies": [],
                "modules": [
                    {"path": "/usr/lib/security/pam_systemd.so", "sha256": "2222222222222222222222222222222222222222222222222222222222222222"}
                ]
            },
            "greeter_pam_stack_verified": true,
            "channel_path": "/run/seatloom/runtime/anchor.sock",
            "channel_mode": 0o600,
            "systemd_version_min": 255,
            "logind_version_min": 255,
            "session_start_timeout_ms": 5000,
            "login_accept_timeout_ms": 1500,
            "take_control_timeout_ms": 1000,
            "avatar_authority": "org.freedesktop.Accounts",
            "avatar_formats": ["png"],
            "avatar_max_bytes": 262144,
            "avatar_max_pixels": 512,
            "release_tier": "managed",
            "seats": [{"logical_seat": "left", "system_seat": "seat0", "card": "/dev/dri/card0"}]
        });
        crate::deployment::DeploymentConfig::parse(&value.to_string()).expect("deployment config")
    }

    fn test_history(name: &str) -> TestHistory {
        use crate::account_authority::{
            start, test_support, write_declaration, AccountAuthorityConfig, ACCOUNT_ADMIN_SOCKET,
            ACCOUNT_DECLARATION_FILE, ACCOUNT_FACTS_SOCKET,
        };
        let root = PathBuf::from("/tmp").join(format!(
            "sl-dm-{name}-{}",
            crate::account_store::random_hex(6).expect("nonce")
        ));
        let runtime = root.join("r");
        fs::create_dir_all(&runtime).expect("runtime");
        let state_root = root.join("state");
        fs::create_dir_all(&state_root).expect("state");
        let uid = nix::unistd::Uid::effective().as_raw();
        let gid = nix::unistd::Gid::effective().as_raw();
        let config = history_deployment_config(uid);
        crate::config_records::sync_config_records(&config, "digest-1", &state_root)
            .expect("records");
        let declaration = root.join(ACCOUNT_DECLARATION_FILE);
        let facts_socket = runtime.join(ACCOUNT_FACTS_SOCKET);
        let admin_socket = runtime.join(ACCOUNT_ADMIN_SOCKET);
        write_declaration(
            &declaration,
            &test_support::test_authority_declaration(
                uid,
                facts_socket.clone(),
                admin_socket.clone(),
            ),
        )
        .expect("declaration");
        let handle = start(AccountAuthorityConfig {
            state_root: state_root.clone(),
            facts_socket,
            admin_socket,
            service_uid: uid,
            service_gid: gid,
            admin_uid: uid,
            declaration_path: Some(declaration.clone()),
            admin_sessions: test_support::default_test_admin_sessions(),
        })
        .expect("start authority");
        let history = AccountHistoryRuntime::new(
            state_root,
            declaration,
            "left".to_string(),
            "seat0".to_string(),
            uid,
        );
        TestHistory {
            root,
            handle,
            history,
        }
    }

    fn record_known_account(history: &AccountHistoryRuntime, account: &str) -> String {
        let fact = history.confirm_login_for_tests(account);
        let seq = history.allocate_success_seq().expect("allocate");
        assert!(history.record_login_success(seq, &fact.account_ref, &fact.display_name));
        fact.account_ref
    }

    fn identity_with_fact(
        history: &AccountHistoryRuntime,
        account: &str,
    ) -> seatloom_core::UserIdentity {
        seatloom_core::UserIdentity {
            account_fact: Some(history.confirm_login_for_tests(account)),
            ..identity(account)
        }
    }

    #[test]
    fn greeter_projection_prefills_a_single_known_account_on_first_open_and_edit_clears_it() {
        let harness = test_history("single-open");
        record_known_account(&harness.history, "alice");
        let mut fixture = Fixture::new(FakeAuth::new(Vec::new()));
        fixture.manager.set_account_history(harness.history.clone());
        fixture.manager.start().expect("start");
        let projected_ref = harness
            .history
            .latest_projection()
            .expect("projection")
            .candidates[0]
            .opaque_ref
            .clone();
        assert_eq!(fixture.manager.view().account(), "alice");
        assert_eq!(fixture.manager.view().selected_ref(), Some(projected_ref));
        assert_eq!(fixture.manager.view().avatar(), AvatarState::Real);
        assert_eq!(fixture.manager.view().focus(), GreeterFocus::Secret);
        assert_eq!(fixture.manager.view().step(), GreeterStep::Secret);
        assert!(fixture.manager.view().two_field_direct());
        assert_eq!(fixture.manager.view().account_candidates().len(), 1);
        assert!(!fixture.manager.view().selector_visible());

        fixture.type_text("pw");
        assert_eq!(fixture.manager.view().secret_len(), 2);
        for _ in 0..3 {
            fixture.press(15);
        }
        assert_eq!(fixture.manager.view().focus(), GreeterFocus::Account);
        fixture.type_text("x");
        assert_eq!(fixture.manager.view().selected_ref(), None);
        assert_eq!(fixture.manager.view().avatar(), AvatarState::Default);
        assert_eq!(fixture.manager.view().secret_len(), 0);
        assert_eq!(fixture.manager.view().account(), "alicex");
    }

    #[test]
    fn greeter_projection_shows_an_unselected_selector_for_multiple_accounts() {
        let harness = test_history("multi-selector");
        record_known_account(&harness.history, "alice");
        record_known_account(&harness.history, "bob");
        let mut fixture = Fixture::new(FakeAuth::new(Vec::new()));
        fixture.manager.set_account_history(harness.history.clone());
        fixture.manager.start().expect("start");
        assert_eq!(fixture.manager.view().account_candidates().len(), 2);
        assert!(fixture.manager.view().selector_visible());
        assert_eq!(fixture.manager.view().selected_ref(), None);
        assert_eq!(fixture.manager.view().avatar(), AvatarState::Default);
        assert_eq!(fixture.manager.view().account(), "");
        assert_eq!(fixture.manager.view().focus(), GreeterFocus::Account);
        assert!(!fixture.manager.view().two_field_direct());
    }

    #[test]
    fn login_success_writes_history_only_after_the_first_frame_is_proven() {
        let harness = test_history("success-write");
        let history = harness.history.clone();
        let mut fixture = Fixture::new(FakeAuth::new(vec![AuthDecision::Success {
            identity: identity_with_fact(&history, "alice"),
            session: None,
        }]));
        fixture.manager.set_account_history(history.clone());
        fixture.manager.start().expect("start");
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |fixture| {
            fixture.manager.view().phase() == GreeterPhase::Preparing
        });
        poll_until(&mut fixture, |fixture| {
            fixture.manager.active_session().is_some()
        });
        fixture.manager.poll();
        let (records, allocated, watermark, _) = history.history_state_for_tests();
        assert!(
            records.is_empty(),
            "a prepared session is not a proven login"
        );
        assert_eq!((allocated, watermark), (1, 0));

        let (_conn, producer_id) = activate_existing_producer(&fixture.engine, 1, 1);
        fixture.manager.poll();
        let (records, _, watermark, _) = history.history_state_for_tests();
        assert!(records.is_empty(), "no first frame means no history write");
        assert_eq!(watermark, 0);

        {
            let mut engine = fixture.engine.lock().expect("engine");
            engine.system_mut().first_frame_presented(
                seatloom_core::FirstFrameProof::current(true, true, true, true, true),
                RouteFacts {
                    domain: 1,
                    producer_id,
                    authorization_generation: 1,
                },
            );
        }
        fixture.manager.poll();
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Desktop
        );
        let (records, allocated, watermark, _) = history.history_state_for_tests();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].display_name, "alice");
        assert_eq!((allocated, watermark), (1, 1));

        fixture.manager.poll();
        let (records, allocated, watermark, _) = history.history_state_for_tests();
        assert_eq!(records.len(), 1);
        assert_eq!((allocated, watermark), (1, 1));
    }

    #[test]
    fn denied_login_and_unproven_preparation_write_no_history() {
        let denied = test_history("denied");
        let denied_history = denied.history.clone();
        let mut fixture = Fixture::new(FakeAuth::new(vec![AuthDecision::Denied]));
        fixture.manager.set_account_history(denied_history.clone());
        fixture.manager.start().expect("start");
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |fixture| {
            fixture.manager.view().phase() == GreeterPhase::Failed
        });
        let (records, allocated, watermark, _) = denied_history.history_state_for_tests();
        assert!(records.is_empty());
        assert_eq!((allocated, watermark), (1, 0));

        let prepared = test_history("prepared");
        let prepared_history = prepared.history.clone();
        let mut fixture = Fixture::new(FakeAuth::new(vec![AuthDecision::Success {
            identity: identity_with_fact(&prepared_history, "alice"),
            session: None,
        }]));
        fixture
            .manager
            .set_account_history(prepared_history.clone());
        fixture.manager.start().expect("start");
        submit_credentials(&mut fixture, "alice");
        poll_until(&mut fixture, |fixture| {
            fixture.manager.view().phase() == GreeterPhase::Preparing
        });
        poll_until(&mut fixture, |fixture| {
            fixture.manager.active_session().is_some()
        });
        fixture.manager.poll();
        let (records, _, watermark, _) = prepared_history.history_state_for_tests();
        assert!(records.is_empty());
        assert_eq!(watermark, 0);
    }

    #[test]
    fn login_without_an_authority_issued_fact_writes_no_history() {
        let harness = test_history("self-reported");
        let history = harness.history.clone();
        let mut fixture = Fixture::new(FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]));
        fixture.manager.set_account_history(history.clone());
        enter_desktop(&mut fixture);
        let (records, allocated, watermark, _) = history.history_state_for_tests();
        assert!(
            records.is_empty(),
            "a self-reported name is not an authority-issued account reference"
        );
        assert_eq!((allocated, watermark), (1, 0));

        let forged_harness = test_history("forged-fact");
        let forged_history = forged_harness.history.clone();
        let forged = seatloom_core::UserIdentity {
            account_fact: Some(seatloom_core::auth::LoginAccountFact {
                account_ref: "alice".to_string(),
                display_name: "alice".to_string(),
                authority_generation: 1,
            }),
            ..identity("alice")
        };
        let mut fixture = Fixture::new(FakeAuth::new(vec![AuthDecision::Success {
            identity: forged,
            session: None,
        }]));
        fixture.manager.set_account_history(forged_history.clone());
        enter_desktop(&mut fixture);
        let (records, _, watermark, _) = forged_history.history_state_for_tests();
        assert!(records.is_empty());
        assert_eq!(watermark, 0);
        assert!(
            matches!(
                crate::account_authority::admin_request(
                    &forged_harness.handle.admin_socket,
                    &crate::account_authority::AdminRequest::ShowAccount {
                        account: "alice".to_string(),
                    },
                )
                .expect("admin"),
                crate::account_authority::AdminResponse::Err { .. }
            ),
            "a self-reported name must never create an authority account"
        );
    }

    #[test]
    fn clear_while_logged_in_keeps_the_session_and_empties_the_projection_on_logout() {
        let harness = test_history("clear-desktop");
        let history = harness.history.clone();
        let mut fixture = Fixture::new(FakeAuth::new(vec![AuthDecision::Success {
            identity: identity_with_fact(&history, "alice"),
            session: None,
        }]));
        fixture.manager.set_account_history(history.clone());
        enter_desktop(&mut fixture);
        assert_eq!(history.history_state_for_tests().0.len(), 1);
        let binding = history.current_binding().expect("binding");
        let reply = history.clear_authorized_for_tests(ClearHistoryRequest {
            request_ref: "clear-desktop-1".to_string(),
            logical_seat_ref: binding.logical_seat_ref.clone(),
            binding_generation: binding.binding_generation,
        });
        assert_eq!(reply.result, ClearHistoryResult::Completed);
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Desktop
        );
        assert_eq!(fixture.manager.active_session(), Some(42));
        assert!(history.history_state_for_tests().0.is_empty());

        fixture.launcher.exits.store(true, Ordering::SeqCst);
        poll_until(&mut fixture, |fixture| {
            fixture.engine.lock().expect("engine").system().state() == SeatState::Greeter
        });
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Ready);
        assert_eq!(fixture.manager.view().account(), "");
        assert_eq!(fixture.manager.view().selected_ref(), None);
        assert!(fixture.manager.view().account_candidates().is_empty());
    }

    #[test]
    fn clear_during_an_inflight_attempt_blocks_its_late_success_event() {
        let harness = test_history("clear-inflight");
        let history = harness.history.clone();
        record_known_account(&history, "alice");
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity_with_fact(&history, "alice"),
            session: None,
        }]);
        let gate = auth.block_finish();
        let mut fixture = Fixture::new(auth);
        fixture.manager.set_account_history(history.clone());
        fixture.manager.start().expect("start");
        assert_eq!(fixture.manager.view().account(), "alice");
        fixture.type_text("hunter2");
        fixture.press(28);
        poll_until(&mut fixture, |fixture| {
            fixture.auth.finish_entered.load(Ordering::SeqCst) == 1
        });

        let binding = history.current_binding().expect("binding");
        let reply = history.clear_authorized_for_tests(ClearHistoryRequest {
            request_ref: "clear-inflight-1".to_string(),
            logical_seat_ref: binding.logical_seat_ref.clone(),
            binding_generation: binding.binding_generation,
        });
        assert_eq!(reply.result, ClearHistoryResult::Completed);
        fixture.manager.poll();
        gate.send(()).expect("release auth");
        poll_until(&mut fixture, |fixture| {
            fixture.manager.view().phase() == GreeterPhase::Preparing
        });
        poll_until(&mut fixture, |fixture| {
            fixture.manager.active_session().is_some()
        });
        let (_conn, producer_id) = activate_existing_producer(&fixture.engine, 1, 1);
        fixture.manager.poll();
        {
            let mut engine = fixture.engine.lock().expect("engine");
            engine.system_mut().first_frame_presented(
                seatloom_core::FirstFrameProof::current(true, true, true, true, true),
                RouteFacts {
                    domain: 1,
                    producer_id,
                    authorization_generation: 1,
                },
            );
        }
        fixture.manager.poll();
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Desktop
        );
        fixture.manager.poll();
        let (records, allocated, watermark, _) = history.history_state_for_tests();
        assert!(
            records.is_empty(),
            "a pre-clear success event must not write"
        );
        assert_eq!(watermark, 2);
        assert_eq!(allocated, 2);

        fixture.launcher.exits.store(true, Ordering::SeqCst);
        poll_until(&mut fixture, |fixture| {
            fixture.engine.lock().expect("engine").system().state() == SeatState::Greeter
        });
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Ready);
        assert_eq!(fixture.manager.view().account(), "");
        assert_eq!(fixture.manager.view().selected_ref(), None);
        assert!(fixture.manager.view().account_candidates().is_empty());
    }
}

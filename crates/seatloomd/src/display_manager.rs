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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use seatloom_core::{
    AuthDecision, AuthPurpose, AuthRequest, Authenticator, DeviceResumeProof, Engine,
    GreeterAction, GreeterChallenge, GreeterPhase, GreeterPurpose, GreeterView, PamSession,
    ProcessSessionLauncher, SeatState, SessionLaunch, SessionLauncher, TrustedLayerKind,
};

use crate::control::TrustedInputEvent;
use crate::effect::{
    clean_resources, clean_retired, ActiveKind, AuthOutcome, AuthorityKind, CommitOutcome,
    JobRegistry, PlatformStopJob, Presented, SeatEffectCommitter, SessionReadyOutcome, StopOutcome,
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
    Seal {
        ack: Sender<SealReport>,
        deadline: Instant,
    },
    Authority(AuthorityKind),
    Hotplug {
        layout_generation: u32,
    },
}

#[derive(Debug, Clone, Copy)]
pub struct SealReport {
    pub generation: u64,
    pub paused: bool,
}

/// End-to-end budget for one platform disable. Queue wait, gate seal, starter
/// acknowledgement, per-output stop, isolation and the receipt share this
/// single deadline.
pub const PLATFORM_STOP_BUDGET: Duration = Duration::from_millis(1500);

pub type DisplayCommandQueue = Arc<Mutex<VecDeque<DisplayCommand>>>;

/// Drive one platform disable to a terminal outcome inside a single deadline:
/// queue the Seal command, wait for `SealReport`, and force isolation when the
/// display manager does not answer in time. The acknowledge callback receives
/// the same absolute deadline so its own wait is bounded; it is called exactly
/// once, after the Seat is paused or isolated.
pub fn complete_platform_disable(
    commands: &DisplayCommandQueue,
    engine: &Arc<Mutex<Engine>>,
    gate: &StartGate,
    deadline: Instant,
    acknowledge: impl FnOnce(Instant),
) -> SealReport {
    let (ack_tx, ack_rx) = mpsc::channel();
    commands
        .lock()
        .expect("display command lock")
        .push_back(DisplayCommand::Seal {
            ack: ack_tx,
            deadline,
        });
    let report = match ack_rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(report) => report,
        Err(_) => {
            crate::effect::isolate_seat(engine, gate);
            let generation = engine
                .lock()
                .expect("engine lock")
                .system()
                .lifecycle()
                .pause_generation();
            SealReport {
                generation,
                paused: false,
            }
        }
    };
    acknowledge(deadline);
    report
}

/// Non-display-manager disable path. Seals at the stop entry, runs per-output
/// stop and the session disable on a worker outside the Engine lock, and
/// finishes within the same deadline as the managed path. On timeout or
/// failure the Seat is isolated; the acknowledge callback is invoked exactly
/// once, after the paused/isolated outcome, with the same deadline.
pub fn complete_platform_disable_without_manager(
    engine: &Arc<Mutex<Engine>>,
    deadline: Instant,
    acknowledge: impl FnOnce(Instant),
) -> bool {
    let (targets, backend, epoch, start_state) = {
        let mut guard = engine.lock().expect("engine lock");
        guard.seal_effects();
        let targets = guard
            .output_ids()
            .into_iter()
            .filter_map(|output_id| {
                guard
                    .output_generation(output_id)
                    .map(|generation| (output_id, generation))
            })
            .collect::<Vec<_>>();
        let epoch = guard.session_enable_epoch();
        let start_state = guard.system().state();
        (targets, guard.backend_handle(), epoch, start_state)
    };
    let abandon = Arc::new(AtomicBool::new(false));
    let (done_tx, done_rx) = mpsc::channel();
    let worker_backend = backend.clone();
    let worker_targets = targets.clone();
    let worker_engine = engine.clone();
    let worker_abandon = abandon.clone();
    let _ = thread::Builder::new()
        .name("seatloomd-stop".to_string())
        .spawn(move || {
            let mut healthy = true;
            for (output_id, generation) in worker_targets {
                if worker_abandon.load(Ordering::SeqCst)
                    || worker_engine
                        .lock()
                        .expect("engine lock")
                        .session_enable_epoch()
                        != epoch
                {
                    healthy = false;
                    break;
                }
                if worker_backend
                    .lock()
                    .expect("backend lock")
                    .stop_scanout(output_id, generation)
                    .is_err()
                {
                    healthy = false;
                }
            }
            if healthy {
                // Claim the disable under the Engine lock, then run the backend
                // effect after dropping it: the watchdog must be able to
                // quarantine and acknowledge even if this backend call blocks.
                let transition = {
                    let mut guard = worker_engine.lock().expect("engine lock");
                    if worker_abandon.load(Ordering::SeqCst) {
                        None
                    } else {
                        guard.claim_session_disable(epoch)
                    }
                };
                match transition {
                    Some(transition) => {
                        if transition.run(&worker_backend).is_err() {
                            healthy = false;
                        }
                    }
                    None => healthy = false,
                }
            }
            let _ = done_tx.send(healthy);
        });
    let remaining = deadline.saturating_duration_since(Instant::now());
    let healthy = if remaining.is_zero() {
        false
    } else {
        matches!(done_rx.recv_timeout(remaining), Ok(true))
    };
    if !healthy {
        abandon.store(true, Ordering::SeqCst);
    }
    let mut guard = engine.lock().expect("engine lock");
    let state = guard.system().state();
    let recovered = guard.session_enable_epoch() != epoch
        && state != start_state
        && state != seatloom_core::SeatState::Quarantined
        && state != seatloom_core::SeatState::Paused;
    // A newer enable already recovered the Seat: this disable is stale and
    // must not quarantine or override that recovery. If the newer enable has
    // only claimed its epoch (backend still blocked), isolation must still be
    // recorded before the single receipt.
    if recovered {
        drop(guard);
        acknowledge(deadline);
        return false;
    }
    let already_paused = state == seatloom_core::SeatState::Paused;
    let paused = if healthy
        && Instant::now() < deadline
        && guard.system().state() != seatloom_core::SeatState::Quarantined
    {
        for (output_id, _) in &targets {
            guard.settle_scanout_stop(*output_id);
        }
        if already_paused {
            true
        } else {
            let step = guard.system_mut().suspend();
            step.state == seatloom_core::SeatState::Paused
        }
    } else {
        false
    };
    if !paused {
        guard.system_mut().quarantine();
        for output_id in guard.output_ids() {
            guard.quarantine_output(output_id, seatloom_core::QuarantineReason::StopScanUnproven);
        }
    }
    drop(guard);
    acknowledge(deadline);
    paused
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
    pub preparation_timeout: Duration,
    pub auth_timeout: Duration,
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
            preparation_timeout: Duration::from_secs(15),
            auth_timeout: Duration::from_secs(30),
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

struct PendingAuth {
    job_id: u64,
    unlock: bool,
    attempt_id: u64,
    deadline: Instant,
}

struct PendingSession {
    job_id: u64,
    pam_session: Option<PamSession>,
    deadline: Instant,
}

struct PendingSeal {
    ack: Sender<SealReport>,
    deadline: Instant,
    generation: u64,
    job: PlatformStopJob,
}

pub struct DisplayManager {
    committer: SeatEffectCommitter,
    config: DisplayManagerConfig,
    auth_available: bool,
    launcher_available: bool,
    trusted: TrustedInputQueue,
    commands: DisplayCommandQueue,
    view: GreeterView,
    starter: Option<Starter>,
    gate: Arc<StartGate>,
    #[allow(dead_code)]
    hooks: Arc<StarterHooks>,
    dirty: bool,
    retire_pending: bool,
    last_state: Option<SeatState>,
    shift: bool,
    pending_auth: Option<PendingAuth>,
    pending_session: Option<PendingSession>,
    pending_seal: Option<PendingSeal>,
    buffered_events: VecDeque<StartEvent>,
}

impl DisplayManager {
    pub fn new(
        engine: Arc<Mutex<Engine>>,
        outputs: Vec<DisplayOutput>,
        config: DisplayManagerConfig,
        auth: Option<Arc<dyn Authenticator>>,
        launcher: Option<Arc<dyn SessionLauncher>>,
        trusted: TrustedInputQueue,
        commands: Option<DisplayCommandQueue>,
    ) -> Self {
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
        let view = GreeterView::new(
            &config.seat_name,
            &config.host_label,
            config.rescue_available,
        );
        let jobs = Arc::new(Mutex::new(JobRegistry::default()));
        let gate = Arc::new(StartGate::new());
        let segments = Arc::new(Mutex::new(()));
        let hooks = Arc::new(StarterHooks::new());
        let starter = if auth.is_some() || launcher.is_some() {
            Some(spawn_starter(StarterDeps {
                gate: gate.clone(),
                engine: engine.clone(),
                jobs: jobs.clone(),
                auth: auth.clone(),
                launcher: launcher.clone(),
                hooks: hooks.clone(),
                segments: segments.clone(),
            }))
        } else {
            None
        };
        let mut committer = SeatEffectCommitter::new(engine, outputs, jobs, gate.clone(), segments);
        committer.set_timeouts(config.auth_timeout, config.preparation_timeout);
        DisplayManager {
            committer,
            config,
            auth_available: auth.is_some(),
            launcher_available: launcher.is_some(),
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
            pending_auth: None,
            pending_session: None,
            pending_seal: None,
            buffered_events: VecDeque::new(),
        }
    }

    pub fn view(&self) -> &GreeterView {
        &self.view
    }

    pub fn active_session(&self) -> Option<u32> {
        self.committer.active_session()
    }

    pub fn greeter_phase(&self) -> GreeterPhase {
        self.view.phase()
    }

    /// Shared start gate, so the platform watchdog can seal it without
    /// waiting for a bounded start that is still in flight.
    pub fn gate(&self) -> Arc<StartGate> {
        self.gate.clone()
    }

    #[cfg(test)]
    pub fn committer(&mut self) -> &mut SeatEffectCommitter {
        &mut self.committer
    }

    #[cfg(test)]
    pub fn set_before_start(&mut self, hook: impl Fn() + Send + Sync + 'static) {
        *self.hooks.before_start.lock().expect("before_start hook") = Some(Arc::new(hook));
    }

    #[cfg(test)]
    pub fn set_after_start(&mut self, hook: impl Fn() + Send + Sync + 'static) {
        *self.hooks.after_start.lock().expect("after_start hook") = Some(Arc::new(hook));
    }

    /// Show the initial safe surface and enter the Greeter. A missing input
    /// backend or authentication service leaves the Seat in `checking` and
    /// shows that the login entry is unavailable instead of accepting input.
    pub fn start(&mut self) -> Result<(), DisplayError> {
        let operating = self
            .committer
            .outputs()
            .iter()
            .copied()
            .find(|output| {
                output.width >= seatloom_core::greeter::MIN_WIDTH
                    && output.height >= seatloom_core::greeter::MIN_HEIGHT
            })
            .map(|output| output.output_id);
        self.committer.set_operating_output(operating);
        if !self.auth_available || !self.launcher_available || !self.config.input_available {
            self.view.set_unavailable();
            let state = self
                .committer
                .present_initial(&mut self.view, false, false)?;
            self.last_state = Some(state);
            return Ok(());
        }
        if operating.is_none() {
            self.view.set_insufficient_viewport();
            let state = self
                .committer
                .present_initial(&mut self.view, false, false)?;
            self.last_state = Some(state);
            return Ok(());
        }
        self.view.set_ready();
        let state = self.committer.present_initial(&mut self.view, true, true)?;
        self.set_challenge(self.committer.challenge());
        self.last_state = Some(state);
        self.dirty = false;
        Ok(())
    }

    fn apply_command(&mut self, command: DisplayCommand) {
        match command {
            DisplayCommand::Lock => {
                let outcome = self.committer.commit_lock(&mut self.view);
                self.apply_presented(outcome);
            }
            DisplayCommand::Logout => {
                let outcome = self.committer.commit_logout(&mut self.view);
                self.apply_presented(outcome);
            }
            DisplayCommand::Resume {
                device_reprobed,
                new_device_generation,
            } => {
                let outcome = self.committer.commit_resume(
                    &mut self.view,
                    DeviceResumeProof {
                        device_reprobed,
                        new_device_generation,
                    },
                );
                self.apply_presented(outcome);
            }
            DisplayCommand::Seal { ack, deadline } => {
                if let Some(pending) = self.pending_seal.take() {
                    let outcome = self.committer.finish_platform_stop(pending.job, None);
                    let report = SealReport {
                        generation: pending.generation,
                        paused: matches!(outcome, StopOutcome::Paused),
                    };
                    self.finish_seal(pending.ack, report);
                }
                match self.committer.seal_until(deadline) {
                    Some(outcome) => {
                        let ack_ok = self.seal_starter_until(deadline);
                        if ack_ok && Instant::now() < deadline {
                            let job = self.committer.begin_platform_stop(deadline);
                            self.pending_seal = Some(PendingSeal {
                                ack,
                                deadline,
                                generation: outcome.generation,
                                job,
                            });
                        } else {
                            self.committer.force_isolate();
                            self.finish_seal(
                                ack,
                                SealReport {
                                    generation: outcome.generation,
                                    paused: false,
                                },
                            );
                        }
                    }
                    None => {
                        self.committer.force_isolate();
                        let report = SealReport {
                            generation: self.committer.pause_generation(),
                            paused: false,
                        };
                        self.finish_seal(ack, report);
                    }
                }
            }
            DisplayCommand::Authority(kind) => {
                let outcome = self.committer.commit_authority(kind);
                self.apply_simple(outcome);
            }
            DisplayCommand::Hotplug { layout_generation } => {
                let outcome = self.committer.commit_hotplug(layout_generation);
                self.apply_simple(outcome);
            }
        }
    }

    fn finish_seal(&mut self, ack: Sender<SealReport>, report: SealReport) {
        let pending = self.pending_session.take();
        self.pending_auth = None;
        self.last_state = Some(self.committer.state());
        self.dirty = false;
        let _ = ack.send(report);
        // Cleanup runs after the receipt so a blocking PAM close or child reap
        // cannot stretch the platform stop past its deadline.
        if let Some(pending) = pending {
            self.committer.finish_pending_job(pending.job_id);
            clean_resources(None, pending.pam_session);
        }
    }

    fn poll_pending_seal(&mut self) {
        let Some(pending) = self.pending_seal.as_ref() else {
            return;
        };
        let result = pending.job.try_result();
        let expired = result.is_none() && self.committer.now() >= pending.deadline;
        if result.is_none() && !expired {
            return;
        }
        let pending = self.pending_seal.take().expect("pending seal");
        let outcome = self.committer.finish_platform_stop(pending.job, result);
        let report = SealReport {
            generation: pending.generation,
            paused: matches!(outcome, StopOutcome::Paused),
        };
        self.finish_seal(pending.ack, report);
    }

    fn seal_starter_until(&mut self, deadline: Instant) -> bool {
        let Some(starter) = &self.starter else {
            return true;
        };
        starter.send(StartRequest::Seal);
        loop {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let timeout = deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(50));
            match starter.events().recv_timeout(timeout) {
                Ok(StartEvent::SealAck) => return true,
                Ok(event) => self.buffered_events.push_back(event),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return true,
            }
        }
    }

    fn apply_presented(&mut self, outcome: CommitOutcome<Presented>) {
        match outcome {
            CommitOutcome::Committed(presented) => {
                if let Some(retired) = presented.retired {
                    clean_retired(retired);
                }
                self.last_state = Some(presented.state);
                self.dirty = false;
            }
            CommitOutcome::Deferred => {
                self.dirty = true;
            }
            CommitOutcome::Rejected(_) => {
                self.view.set_unavailable();
                self.dirty = true;
            }
            CommitOutcome::Uncertain(_) => {
                self.view.set_unavailable();
                self.dirty = false;
            }
        }
    }

    fn apply_simple(&mut self, outcome: CommitOutcome<()>) {
        match outcome {
            CommitOutcome::Committed(()) => {}
            CommitOutcome::Deferred => {}
            CommitOutcome::Rejected(_) | CommitOutcome::Uncertain(_) => {
                let state = self.committer.state();
                self.view.set_unavailable();
                self.dirty = !matches!(state, SeatState::Quarantined);
            }
        }
    }

    fn set_challenge(&mut self, challenge: Option<(u64, u32)>) {
        self.view
            .set_challenge(challenge.map(|(id, generation)| GreeterChallenge { id, generation }));
    }

    fn event_is_current(&self, event: &TrustedInputEvent) -> bool {
        if self.committer.sealed()
            || matches!(
                self.committer.state(),
                SeatState::Paused | SeatState::Quarantined
            )
        {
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
        if !self.view.can_submit() {
            return;
        }
        match self.committer.commit_begin_auth(&mut self.view) {
            CommitOutcome::Committed(start) => {
                let unlock = start.job.purpose == GreeterPurpose::Unlock;
                let seat_generation = self
                    .committer
                    .engine()
                    .lock()
                    .expect("engine lock")
                    .system()
                    .lifecycle()
                    .seat_generation();
                let seat_id = self
                    .committer
                    .engine()
                    .lock()
                    .expect("engine lock")
                    .seat_id();
                let request = AuthRequest {
                    account: start.submission.account,
                    secret: start.submission.secret,
                    seat_id,
                    seat_generation,
                    challenge_id: start.submission.challenge.id,
                    challenge_generation: start.submission.challenge.generation,
                    purpose: if unlock {
                        AuthPurpose::Unlock
                    } else {
                        AuthPurpose::Login
                    },
                };
                self.pending_auth = Some(PendingAuth {
                    job_id: start.job.id,
                    unlock,
                    attempt_id: start.submission.attempt_id,
                    deadline: start.job.deadline,
                });
                if let Some(starter) = &self.starter {
                    starter.send(StartRequest::Auth {
                        job_id: start.job.id,
                        request,
                    });
                }
                self.last_state = Some(self.committer.state());
                self.dirty = true;
            }
            CommitOutcome::Deferred => {
                self.dirty = true;
            }
            CommitOutcome::Rejected(_) => {
                self.dirty = true;
            }
            CommitOutcome::Uncertain(_) => {
                self.dirty = false;
            }
        }
    }

    fn cancel_attempt(&mut self) {
        let pending = self.pending_auth.take();
        let pending_session = self.pending_session.take();
        if !self.view.cancel() {
            return;
        }
        if let Some(pending) = pending {
            // A cancelled attempt withdraws its own job; the worker result can
            // only reclaim the original PAM session.
            let outcome =
                self.committer
                    .commit_auth_cancel(pending.job_id, pending.unlock, &mut self.view);
            self.apply_simple(outcome);
            self.last_state = Some(self.committer.state());
        }
        if let Some(pending) = pending_session {
            self.committer.finish_pending_job(pending.job_id);
            clean_resources(None, pending.pam_session);
        }
        self.set_challenge(self.committer.challenge());
        self.dirty = true;
    }

    pub fn poll(&mut self) -> bool {
        self.committer
            .set_timeouts(self.config.auth_timeout, self.config.preparation_timeout);
        // Finalize an expired stop before handling queued commands so a Resume
        // sees the isolated/paused outcome instead of a stale state.
        self.poll_pending_seal();
        let commands = {
            let mut queue = self.commands.lock().expect("display command lock");
            std::mem::take(&mut *queue)
        };
        for command in commands {
            self.apply_command(command);
        }
        self.poll_pending_seal();
        let events: Vec<TrustedInputEvent> = {
            let mut queue = self.trusted.lock().expect("trusted input lock");
            std::mem::take(&mut *queue)
        };
        for event in &events {
            self.handle_event(event);
        }
        self.drain_starter_events();
        if self
            .pending_auth
            .as_ref()
            .is_some_and(|pending| self.committer.now() >= pending.deadline)
        {
            let pending = self.pending_auth.take().expect("pending authentication");
            let outcome = self.committer.commit_auth_timeout(
                pending.job_id,
                pending.unlock,
                pending.attempt_id,
                &mut self.view,
            );
            self.apply_simple(outcome);
            self.last_state = Some(self.committer.state());
        }
        if self.any_output_quarantined()
            && !matches!(
                self.view.phase(),
                GreeterPhase::Unavailable | GreeterPhase::InsufficientViewport
            )
        {
            self.view.set_unavailable();
            self.pending_auth = None;
            self.dirty = true;
        }
        self.poll_session();
        self.poll_state();
        let mut presented = false;
        if self.retire_pending {
            match self.committer.commit_retire(&mut self.view) {
                CommitOutcome::Committed(presented_state) => {
                    if let Some(retired) = presented_state.retired {
                        clean_retired(retired);
                    }
                    self.retire_pending = false;
                    self.last_state = Some(presented_state.state);
                    self.dirty = false;
                    presented = true;
                }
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
            match self.committer.commit_redraw(&mut self.view) {
                CommitOutcome::Committed(_) => {
                    self.dirty = false;
                    presented = true;
                }
                CommitOutcome::Deferred => {}
                CommitOutcome::Rejected(_) => {
                    self.dirty = true;
                }
                CommitOutcome::Uncertain(_) => {
                    self.view.set_unavailable();
                    self.dirty = false;
                }
            }
        }
        presented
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
            StartEvent::AuthStarted { .. }
            | StartEvent::SessionStarted { .. }
            | StartEvent::SealAck => {}
            StartEvent::AuthStartFailed { job_id } => {
                if self
                    .pending_auth
                    .as_ref()
                    .is_some_and(|p| p.job_id == job_id)
                {
                    let pending = self.pending_auth.take().expect("pending authentication");
                    let outcome = self.committer.commit_auth_timeout(
                        pending.job_id,
                        pending.unlock,
                        pending.attempt_id,
                        &mut self.view,
                    );
                    self.apply_simple(outcome);
                    self.last_state = Some(self.committer.state());
                }
            }
            StartEvent::AuthResult { job_id, decision } => {
                if !self
                    .pending_auth
                    .as_ref()
                    .is_some_and(|p| p.job_id == job_id)
                {
                    let pam_session = match decision {
                        AuthDecision::Success { session, .. } => session,
                        _ => None,
                    };
                    clean_resources(None, pam_session);
                    return;
                }
                self.pending_auth = None;
                let outcome = self
                    .committer
                    .commit_auth_result(job_id, decision, &mut self.view);
                match outcome {
                    CommitOutcome::Committed(AuthOutcome::Login {
                        session_job,
                        identity,
                        pam_session,
                    }) => {
                        self.pending_session = Some(PendingSession {
                            job_id: session_job.id,
                            pam_session,
                            deadline: session_job.deadline,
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
                            pam_service: self.config.pam_service.clone(),
                        };
                        if let Some(starter) = &self.starter {
                            starter.send(StartRequest::Session {
                                job_id: session_job.id,
                                request,
                            });
                        }
                    }
                    CommitOutcome::Committed(AuthOutcome::Unlocked) => {
                        self.last_state = Some(SeatState::Preparing);
                        self.dirty = true;
                    }
                    CommitOutcome::Committed(AuthOutcome::Failed { pam_session, .. }) => {
                        clean_resources(None, pam_session);
                        self.last_state = Some(self.committer.state());
                        self.dirty = true;
                    }
                    CommitOutcome::Committed(AuthOutcome::Stale { pam_session }) => {
                        clean_resources(None, pam_session);
                        self.dirty = true;
                    }
                    CommitOutcome::Deferred => {
                        self.dirty = true;
                    }
                    CommitOutcome::Rejected(_) => {
                        self.view.set_unavailable();
                        self.dirty = true;
                    }
                    CommitOutcome::Uncertain(_) => {
                        self.view.set_unavailable();
                        self.dirty = false;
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
                    clean_resources(Some(session), None);
                    return;
                }
                let pending = self.pending_session.take().expect("pending session");
                match self.committer.commit_session_ready(
                    job_id,
                    session,
                    pending.pam_session,
                    &mut self.view,
                ) {
                    CommitOutcome::Committed(SessionReadyOutcome::Active) => {
                        self.last_state = Some(self.committer.state());
                        self.dirty = true;
                    }
                    CommitOutcome::Committed(SessionReadyOutcome::Returned {
                        session,
                        pam_session,
                    }) => {
                        clean_resources(Some(session), pam_session);
                        self.dirty = true;
                    }
                    _ => {
                        self.dirty = true;
                    }
                }
            }
            StartEvent::SessionFailed { job_id, error } => {
                eprintln!("seatloomd: session launch failed: {error}");
                let owns = self
                    .pending_session
                    .as_ref()
                    .is_some_and(|pending| pending.job_id == job_id);
                let pending = if owns {
                    self.pending_session.take()
                } else {
                    None
                };
                let outcome = self.committer.commit_session_failed(job_id);
                if let Some(pending) = pending {
                    clean_resources(None, pending.pam_session);
                }
                match outcome {
                    CommitOutcome::Committed(()) => {
                        if owns {
                            self.view.complete_launch_failure();
                            self.last_state = Some(self.committer.state());
                            self.dirty = true;
                        }
                    }
                    CommitOutcome::Deferred => {}
                    _ => {
                        if owns {
                            self.view.set_unavailable();
                            self.dirty = true;
                        }
                    }
                }
            }
        }
    }

    fn poll_session(&mut self) {
        let state = self.committer.state();
        if matches!(state, SeatState::Paused | SeatState::Quarantined) {
            return;
        }
        if let Some(pending) = &self.pending_session {
            if self.committer.now() >= pending.deadline {
                let pending = self.pending_session.take().expect("pending session");
                clean_resources(None, pending.pam_session);
                let outcome = self.committer.commit_session_start_timeout(pending.job_id);
                let committed = matches!(outcome, CommitOutcome::Committed(()));
                self.apply_simple(outcome);
                if committed {
                    self.view.complete_launch_failure();
                }
                self.last_state = Some(self.committer.state());
                return;
            }
        }
        let wait = self.committer.poll_active_session();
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
                    let outcome = self
                        .committer
                        .commit_logout_observed(&mut self.view, Some(&binding));
                    self.apply_presented(outcome);
                } else {
                    let outcome = self
                        .committer
                        .commit_preparation_failed(&binding, &mut self.view);
                    self.apply_simple(outcome);
                    self.last_state = Some(self.committer.state());
                }
            }
            ActiveKind::Failed(_) | ActiveKind::Running => {
                // The commit re-reads the deadline and state under the Engine
                // lock, so a first frame that won the race defers it.
                let outcome = self.committer.commit_preparation_timeout(&mut self.view);
                match outcome {
                    CommitOutcome::Committed(()) => {
                        self.last_state = Some(self.committer.state());
                    }
                    CommitOutcome::Deferred => {}
                    _ => {
                        self.view.set_unavailable();
                        self.dirty = true;
                    }
                }
            }
        }
    }

    fn poll_state(&mut self) {
        let state = self.committer.state();
        if self.last_state != Some(state) {
            match state {
                SeatState::Retiring => {
                    self.retire_pending = true;
                    self.dirty = true;
                }
                SeatState::Desktop
                | SeatState::Greeter
                | SeatState::Locked
                | SeatState::Preparing
                | SeatState::Recovering => {
                    let outcome = self
                        .committer
                        .commit_state_presentation(&mut self.view, state);
                    self.apply_presented(outcome);
                }
                _ => {}
            }
            if self.committer.state() == state {
                self.last_state = Some(state);
            }
        }
        if state == SeatState::Preparing
            && self.committer.has_active_producer()
            && self
                .committer
                .has_trusted_kind(TrustedLayerKind::BlockingMessage)
        {
            let outcome = self.committer.commit_clear_blocking();
            if matches!(outcome, CommitOutcome::Committed(())) {
                self.dirty = true;
            }
        }
    }

    fn any_output_quarantined(&self) -> bool {
        self.committer
            .outputs()
            .iter()
            .any(|output| self.committer.is_output_quarantined(output.output_id))
    }
}

impl Drop for DisplayManager {
    fn drop(&mut self) {
        if let Some(active) = self.committer.take_active() {
            clean_retired(crate::effect::Retired {
                session: Some(active.session),
                pam_session: active.pam_session,
            });
        }
        if let Some(pending) = self.pending_session.take() {
            clean_resources(None, pending.pam_session);
        }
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
    use std::os::fd::BorrowedFd;
    use std::os::unix::process::ExitStatusExt;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc::{channel, Receiver};
    use std::thread;

    use seatloom_core::credential::CredentialSigner;
    use seatloom_core::{
        AuthStage, BackendDecision, BackendFrame, DeviceEvent, EngineConfig, HeadlessBackend,
        Inbound, InputKind, ManualClock, OutputConfig, PeerIdentity, PendingAuthentication,
        PendingSession, PresentationBackend, RouteFacts, ScanoutStopEvidence, SeatConfig,
        SessionError, StaticProcessVerifier, SystemLayer,
    };
    use seatloom_protocol::{ActivateProducer, Hello, Message, SubmitBuffer, VersionRange};

    use crate::effect::{ActiveKind, ActiveWait, AuthorityKind, SeatEffectCommitter, SessionJob};

    struct RecordingBackend {
        inner: HeadlessBackend,
        disabled: Arc<AtomicBool>,
        submissions: Arc<AtomicUsize>,
        reject_next: Arc<AtomicUsize>,
        stop_unproven: Arc<AtomicBool>,
        stop_gate: Arc<Mutex<Option<Receiver<()>>>>,
        calls: Arc<Mutex<Vec<&'static str>>>,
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
            if self.disabled.load(Ordering::SeqCst) {
                return BackendDecision::Uncertain(seatloom_protocol::Reason::Unavailable);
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
            self.calls.lock().expect("calls").push("stop");
            if let Some(receiver) = self.stop_gate.lock().expect("stop gate").take() {
                let _ = receiver.recv();
            }
            if self.stop_unproven.load(Ordering::SeqCst) {
                return Err(seatloom_core::BackendError::Unsupported(
                    "injected stop failure".to_string(),
                ));
            }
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
            self.calls
                .lock()
                .expect("calls")
                .push(if enabled { "enable" } else { "disable" });
            Ok(())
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
            self.starts.fetch_add(1, Ordering::SeqCst);
            self.seen
                .lock()
                .expect("seen")
                .push(request.account.clone());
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
        }
    }

    struct Fixture {
        engine: Arc<Mutex<Engine>>,
        auth: Arc<FakeAuth>,
        launcher: Arc<FakeLauncher>,
        commands: DisplayCommandQueue,
        backend_disabled: Arc<AtomicBool>,
        submissions: Arc<AtomicUsize>,
        reject_next: Arc<AtomicUsize>,
        stop_unproven: Arc<AtomicBool>,
        stop_gate: Arc<Mutex<Option<Receiver<()>>>>,
        calls: Arc<Mutex<Vec<&'static str>>>,
        manager: DisplayManager,
        clock: Arc<ManualClock>,
    }

    impl Fixture {
        fn new(auth: Arc<FakeAuth>) -> Self {
            Self::with(auth, true)
        }

        fn without_launcher(auth: Arc<FakeAuth>) -> Self {
            Self::with(auth, false)
        }

        fn with(auth: Arc<FakeAuth>, with_launcher: bool) -> Self {
            let verifier = Arc::new(StaticProcessVerifier::new());
            verifier.add(42, 7, 1000);
            let backend_disabled = Arc::new(AtomicBool::new(false));
            let submissions = Arc::new(AtomicUsize::new(0));
            let reject_next = Arc::new(AtomicUsize::new(0));
            let stop_unproven = Arc::new(AtomicBool::new(false));
            let stop_gate = Arc::new(Mutex::new(None));
            let calls = Arc::new(Mutex::new(Vec::new()));
            let clock = Arc::new(ManualClock::new(1));
            let backend = RecordingBackend {
                inner: HeadlessBackend::new(Arc::new(ManualClock::new(1))),
                disabled: backend_disabled.clone(),
                submissions: submissions.clone(),
                reject_next: reject_next.clone(),
                stop_unproven: stop_unproven.clone(),
                stop_gate: stop_gate.clone(),
                calls: calls.clone(),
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
            let commands: DisplayCommandQueue = Arc::new(Mutex::new(VecDeque::new()));
            let manager = DisplayManager::new(
                engine.clone(),
                vec![DisplayOutput {
                    output_id: 1,
                    width: 640,
                    height: 480,
                }],
                DisplayManagerConfig {
                    host_label: "testhost".to_string(),
                    seat_name: "seat0".to_string(),
                    pam_service: "seatloom".to_string(),
                    session_command: None,
                    session_args: Vec::new(),
                    input_available: true,
                    rescue_available: false,
                    preparation_timeout: Duration::from_secs(5),
                    auth_timeout: Duration::from_secs(5),
                },
                Some(auth.clone() as Arc<dyn Authenticator>),
                with_launcher.then(|| launcher.clone() as Arc<dyn SessionLauncher>),
                trusted,
                Some(commands.clone()),
            );
            Fixture {
                engine,
                clock,
                auth,
                launcher,
                commands,
                backend_disabled,
                submissions,
                reject_next,
                stop_unproven,
                stop_gate,
                calls,
                manager,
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

        fn seal(&mut self) -> SealReport {
            self.seal_with_deadline(Instant::now() + Duration::from_secs(2))
        }

        fn seal_with_deadline(&mut self, deadline: Instant) -> SealReport {
            let (ack, receiver) = channel();
            self.commands
                .lock()
                .expect("commands")
                .push_back(DisplayCommand::Seal { ack, deadline });
            loop {
                self.manager.poll();
                match receiver.try_recv() {
                    Ok(report) => return report,
                    Err(std::sync::mpsc::TryRecvError::Empty) => {}
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        panic!("seal ack channel closed")
                    }
                }
                if Instant::now() >= deadline {
                    self.manager.poll();
                    if let Ok(report) = receiver.try_recv() {
                        return report;
                    }
                }
                thread::sleep(Duration::from_millis(5));
            }
        }

        fn queue_lock(&self) {
            self.commands
                .lock()
                .expect("commands")
                .push_back(DisplayCommand::Lock);
        }

        fn queue_logout(&self) {
            self.commands
                .lock()
                .expect("commands")
                .push_back(DisplayCommand::Logout);
        }

        fn queue_resume(&self, device_reprobed: bool, new_device_generation: u32) {
            self.commands
                .lock()
                .expect("commands")
                .push_back(DisplayCommand::Resume {
                    device_reprobed,
                    new_device_generation,
                });
        }

        fn set_before_credential(&self, hook: impl Fn() + Send + Sync + 'static) {
            *self
                .launcher
                .before_credential
                .lock()
                .expect("before_credential") = Some(Arc::new(hook));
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
        fixture.press(15);
        fixture.type_text("hunter2");
        fixture.press(28);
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
    fn missing_session_launcher_shows_unavailable_without_false_login() {
        let mut fixture = Fixture::without_launcher(FakeAuth::new(vec![AuthDecision::Denied]));
        fixture.manager.start().expect("start");
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Unavailable);
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Checking
        );
        assert!(fixture
            .engine
            .lock()
            .expect("engine")
            .system()
            .trusted_challenge()
            .is_none());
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
        fixture.press(15);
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
        fixture.press(15);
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
        fixture.press(15);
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
        fixture.press(15);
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
    fn sealed_queued_job_never_calls_pam_or_spawn() {
        let mut fixture = Fixture::new(FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]));
        fixture.manager.start().expect("start");
        let report = fixture.seal();
        assert!(report.paused);
        fixture.type_text("alice");
        fixture.press(15);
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
    fn start_that_won_the_gate_crosses_the_boundary_then_seal_reclaims_it() {
        let mut fixture = Fixture::new(FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]));
        fixture.manager.start().expect("start");
        let gate_held = Arc::new(AtomicUsize::new(0));
        let signaled = gate_held.clone();
        fixture.manager.set_before_start(move || {
            signaled.fetch_add(1, Ordering::SeqCst);
            // The starter holds the gate across this bounded entry; a stop
            // waits for it and then observes that the start won.
            thread::sleep(Duration::from_millis(120));
        });
        fixture.type_text("alice");
        fixture.press(15);
        fixture.type_text("hunter2");
        fixture.press(28);
        let deadline = Instant::now() + Duration::from_secs(2);
        while gate_held.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(gate_held.load(Ordering::SeqCst) > 0);
        let report = fixture.seal();
        assert!(report.paused);
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 1);
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Paused
        );
        // The late result belongs to the withdrawn job: no login, no session.
        thread::sleep(Duration::from_millis(50));
        fixture.manager.poll();
        assert_eq!(fixture.engine.lock().expect("engine").login_count(), 0);
        assert_eq!(fixture.manager.active_session(), None);
    }

    #[test]
    fn seal_does_not_wait_for_a_blocked_external_call_and_the_late_result_only_reclaims() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let release = auth.block_finish();
        let entered = auth.finish_entered.clone();
        let mut fixture = Fixture::new(auth);
        fixture.manager.start().expect("start");
        fixture.type_text("alice");
        fixture.press(15);
        fixture.type_text("hunter2");
        fixture.press(28);
        let deadline = Instant::now() + Duration::from_secs(2);
        while entered.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(entered.load(Ordering::SeqCst) > 0);
        let started = Instant::now();
        let report = fixture.seal();
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(report.paused);
        drop(release);
        thread::sleep(Duration::from_millis(50));
        fixture.manager.poll();
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Paused
        );
        assert_eq!(fixture.engine.lock().expect("engine").login_count(), 0);
        assert_eq!(fixture.manager.active_session(), None);
    }

    #[test]
    fn paused_redraw_after_stop_is_deferred_without_backend_or_challenge_change() {
        let mut fixture = Fixture::new(FakeAuth::new(vec![AuthDecision::Denied]));
        fixture.manager.start().expect("start");
        fixture
            .engine
            .lock()
            .expect("engine")
            .system_mut()
            .suspend();
        // The stop clears the challenge and seals effects; the redraw must not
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
    fn redraw_started_before_a_stop_completes_once_then_the_stop_publishes() {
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
    fn platform_resume_after_a_stop_presents_exactly_one_safe_frame_then_publishes() {
        let mut fixture = Fixture::new(FakeAuth::new(vec![AuthDecision::Denied]));
        fixture.manager.start().expect("start");
        let report = fixture.seal();
        assert!(report.paused);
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
    fn platform_resume_after_rollback_redecides_to_greeter_in_one_commit() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth);
        enter_desktop(&mut fixture);
        assert_eq!(fixture.manager.active_session(), Some(42));
        let report = fixture.seal();
        assert!(report.paused);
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
    fn platform_resume_reactivates_the_retained_producer_and_reaches_desktop() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let mut fixture = Fixture::new(auth);
        enter_desktop(&mut fixture);
        let report = fixture.seal();
        assert!(report.paused);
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
        fixture
            .commands
            .lock()
            .expect("commands")
            .push_back(DisplayCommand::Authority(AuthorityKind::ControlPlaneLost {
                safe_state_proven: true,
            }));
        fixture.manager.poll();
        let engine = fixture.engine.lock().expect("engine");
        assert_eq!(engine.system().state(), SeatState::Paused);
        assert!(engine.system().lifecycle().pause_generation() > pause_before);
        assert!(engine.system().lifecycle().effects_sealed());
    }

    #[test]
    fn resume_with_an_explicit_device_generation_presents_once() {
        let mut fixture = Fixture::new(FakeAuth::new(vec![AuthDecision::Denied]));
        fixture.manager.start().expect("start");
        fixture.seal();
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
            // The stop lands between the start boundary and credential
            // issuance, so the job is withdrawn before it can sign anything.
            engine.lock().expect("engine").system_mut().suspend();
        });
        fixture.manager.start().expect("start");
        fixture.type_text("alice");
        fixture.press(15);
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
    fn stop_without_scanout_evidence_isolates_instead_of_declaring_paused() {
        let mut fixture = Fixture::new(FakeAuth::new(vec![AuthDecision::Denied]));
        fixture.manager.start().expect("start");
        fixture.stop_unproven.store(true, Ordering::SeqCst);
        let report = fixture.seal();
        assert!(!report.paused);
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Quarantined
        );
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
        fixture
            .commands
            .lock()
            .expect("commands")
            .push_back(DisplayCommand::Authority(AuthorityKind::GpuReset));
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
        fixture.press(15);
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
        fixture.press(15);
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
        fixture.press(15);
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
    fn slow_authentication_times_out_and_a_late_result_is_ignored() {
        let auth = FakeAuth::new(vec![AuthDecision::Success {
            identity: identity("alice"),
            session: None,
        }]);
        let release = auth.block_finish();
        let entered = auth.finish_entered.clone();
        let mut fixture = Fixture::new(auth);
        fixture.manager.config.auth_timeout = Duration::from_millis(20);
        fixture.manager.start().expect("start");
        fixture.type_text("alice");
        fixture.press(15);
        fixture.type_text("hunter2");
        fixture.press(28);
        poll_until(&mut fixture, |_| entered.load(Ordering::SeqCst) > 0);
        poll_until(&mut fixture, |fixture| {
            fixture.manager.view().phase() == GreeterPhase::Unavailable
        });
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Greeter
        );
        drop(release);
        thread::sleep(Duration::from_millis(20));
        fixture.manager.poll();
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Unavailable);
        assert_eq!(fixture.manager.active_session(), None);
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
        fixture.press(15);
        fixture.type_text("hunter2");
        fixture.press(28);
        poll_until(&mut fixture, |_| entered.load(Ordering::SeqCst) > 0);
        assert_eq!(fixture.manager.view().phase(), GreeterPhase::Authenticating);
        let layout = fixture.manager.view().layout(640, 480);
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
        assert!(fixture.seal().paused);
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
    fn a_late_pre_stop_authentication_cannot_start_or_authorize() {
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
        assert!(fixture.seal().paused);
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
            .pending_auth
            .as_ref()
            .expect("pending authentication")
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
    fn a_blocked_start_does_not_hold_the_platform_stop_past_its_deadline() {
        let mut fixture = Fixture::new(FakeAuth::new(vec![AuthDecision::Denied]));
        fixture.manager.start().expect("start");
        let (entered_tx, entered_rx) = channel();
        let (release, blocked) = channel::<()>();
        let blocked = Arc::new(Mutex::new(blocked));
        fixture.manager.set_before_start(move || {
            let _ = entered_tx.send(());
            let _ = blocked.lock().expect("blocked").recv();
        });
        submit_credentials(&mut fixture, "alice");
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("starter reached the gate");
        let started = Instant::now();
        let report = fixture.seal_with_deadline(Instant::now() + Duration::from_millis(120));
        assert!(!report.paused);
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Quarantined
        );
        drop(release);
        thread::sleep(Duration::from_millis(20));
        fixture.manager.poll();
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Quarantined
        );
    }

    #[test]
    fn expired_stop_confirmation_isolates_instead_of_declaring_paused() {
        let mut fixture = Fixture::new(FakeAuth::new(vec![AuthDecision::Denied]));
        fixture.manager.start().expect("start");
        let report = fixture.seal_with_deadline(Instant::now() - Duration::from_millis(1));
        assert!(!report.paused);
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Quarantined
        );
    }

    #[test]
    fn managed_stop_polls_through_a_blocked_backend_and_isolates_by_deadline() {
        let mut fixture = Fixture::new(FakeAuth::new(vec![AuthDecision::Denied]));
        fixture.manager.start().expect("start");
        let (release, block) = channel::<()>();
        *fixture.stop_gate.lock().expect("stop gate") = Some(block);
        let release_timer = thread::spawn(move || {
            thread::sleep(Duration::from_millis(400));
            drop(release);
        });
        let (ack, ack_rx) = channel::<SealReport>();
        let deadline = Instant::now() + Duration::from_millis(80);
        fixture
            .commands
            .lock()
            .expect("commands")
            .push_back(DisplayCommand::Seal { ack, deadline });
        // A Resume queued behind the stop must be processed by the same poll
        // loop even while the stop worker is blocked in the backend.
        fixture
            .commands
            .lock()
            .expect("commands")
            .push_back(DisplayCommand::Resume {
                device_reprobed: true,
                new_device_generation: 0,
            });
        let started = Instant::now();
        fixture.manager.poll();
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "poll blocked behind the stopped backend: {:?}",
            started.elapsed()
        );
        assert!(fixture.commands.lock().expect("commands").is_empty());
        let report = loop {
            if let Ok(report) = ack_rx.try_recv() {
                break report;
            }
            assert!(
                Instant::now() < deadline + Duration::from_millis(300),
                "managed stop missed its deadline"
            );
            fixture.manager.poll();
            thread::sleep(Duration::from_millis(5));
        };
        assert!(started.elapsed() < Duration::from_millis(400));
        assert!(!report.paused);
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Quarantined
        );
        assert!(ack_rx.try_recv().is_err(), "receipt must be unique");
        assert_eq!(
            fixture.calls.lock().expect("calls").clone(),
            vec!["stop"],
            "the blocked stop must not run a late disable"
        );
        release_timer.join().expect("release timer");
        thread::sleep(Duration::from_millis(40));
        fixture.manager.poll();
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Quarantined
        );
        assert_eq!(
            fixture.calls.lock().expect("calls").clone(),
            vec!["stop"],
            "a late worker must not disable after isolation"
        );
        assert!(ack_rx.try_recv().is_err());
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
            ActiveWait {
                kind: ActiveKind::Running,
                binding: Some(binding),
            } => binding,
            _ => panic!("expected a running active session"),
        };
        let mut wrong = binding;
        wrong.authorized_login = None;
        let outcome = fixture
            .manager
            .committer
            .commit_preparation_failed(&wrong, &mut fixture.manager.view);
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
        let outcome = fixture
            .manager
            .committer
            .commit_preparation_failed(&binding, &mut fixture.manager.view);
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
            fixture.manager.view().phase() == GreeterPhase::Unavailable
        });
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
    fn a_seal_between_pam_segments_prevents_the_session_open() {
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
        let sealed = Arc::new(AtomicBool::new(false));
        let sealed_flag = sealed.clone();
        let handle = thread::spawn(move || {
            let mut committer = SeatEffectCommitter::new(engine, outputs, jobs, gate, segments);
            let outcome = committer.seal_until(Instant::now() + Duration::from_secs(2));
            sealed_flag.store(outcome.is_some(), Ordering::SeqCst);
        });
        // The credential effect holds the segment gate, so the seal cannot
        // land between the permit check and the PAM effect.
        thread::sleep(Duration::from_millis(40));
        assert!(!sealed.load(Ordering::SeqCst));
        drop(release_creds);
        poll_until(&mut fixture, |_| between_entered.load(Ordering::SeqCst) > 0);
        handle.join().expect("seal thread");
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
    fn a_platform_disable_is_bounded_and_isolates_before_the_single_receipt() {
        let mut fixture = Fixture::new(FakeAuth::new(vec![AuthDecision::Denied]));
        fixture.manager.start().expect("start");
        let commands: DisplayCommandQueue = Arc::new(Mutex::new(VecDeque::new()));
        let deadline = Instant::now() + Duration::from_millis(80);
        let started = Instant::now();
        let mut acks = 0usize;
        let mut isolated_before_ack = false;
        let report = complete_platform_disable(
            &commands,
            &fixture.engine,
            &fixture.manager.gate(),
            deadline,
            |ack_deadline| {
                acks += 1;
                assert!(Instant::now() <= ack_deadline + Duration::from_millis(80));
                isolated_before_ack = fixture.engine.lock().expect("engine").system().state()
                    == SeatState::Quarantined;
            },
        );
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(!report.paused);
        assert_eq!(acks, 1);
        assert!(isolated_before_ack);
        assert!(fixture.manager.gate().is_sealed());
        assert_eq!(
            fixture.engine.lock().expect("engine").system().state(),
            SeatState::Quarantined
        );
    }

    struct StallingBackend {
        inner: HeadlessBackend,
        gate: Arc<Mutex<Option<Receiver<()>>>>,
        entered: Arc<AtomicUsize>,
        calls: Arc<Mutex<Vec<&'static str>>>,
        enabled: Arc<AtomicBool>,
    }

    impl PresentationBackend for StallingBackend {
        fn submit(&mut self, frame: &BackendFrame, storage: &[BorrowedFd<'_>]) -> BackendDecision {
            self.inner.submit(frame, storage)
        }

        fn stop_scanout(
            &mut self,
            output_id: u64,
            generation: u32,
        ) -> Result<ScanoutStopEvidence, seatloom_core::BackendError> {
            self.calls.lock().expect("calls").push("stop");
            self.entered.fetch_add(1, Ordering::SeqCst);
            if let Some(receiver) = self.gate.lock().expect("gate").take() {
                let _ = receiver.recv();
            }
            Ok(ScanoutStopEvidence {
                output_id,
                output_generation: generation,
                crtc_id: output_id as u32,
                crtc_active: false,
                planes: Vec::new(),
                observed_at_ns: 0,
            })
        }

        fn set_session_enabled(
            &mut self,
            enabled: bool,
        ) -> Result<(), seatloom_core::BackendError> {
            self.calls
                .lock()
                .expect("calls")
                .push(if enabled { "enable" } else { "disable" });
            self.enabled.store(enabled, Ordering::SeqCst);
            self.inner.set_session_enabled(enabled)
        }
    }

    #[test]
    fn non_manager_disable_is_bounded_isolates_and_acknowledges_once() {
        let (release, block) = channel::<()>();
        let gate = Arc::new(Mutex::new(Some(block)));
        let entered = Arc::new(AtomicUsize::new(0));
        let engine = Arc::new(Mutex::new(
            Engine::new(
                EngineConfig::new(SeatConfig {
                    seat_id: 1,
                    outputs: vec![OutputConfig::standard("primary", 640, 480)],
                }),
                Arc::new(ManualClock::new(1)),
                Arc::new(StaticProcessVerifier::new()),
                CredentialSigner::new([1; 32], 1),
                Box::new(StallingBackend {
                    inner: HeadlessBackend::new(Arc::new(ManualClock::new(1))),
                    gate: gate.clone(),
                    entered: entered.clone(),
                    calls: Arc::new(Mutex::new(Vec::new())),
                    enabled: Arc::new(AtomicBool::new(true)),
                }),
            )
            .expect("engine"),
        ));
        engine
            .lock()
            .expect("engine")
            .display_manager_ready(true, true);
        let deadline = Instant::now() + Duration::from_millis(80);
        let started = Instant::now();
        let mut acks = 0usize;
        let mut isolated_before_ack = false;
        let paused = complete_platform_disable_without_manager(&engine, deadline, |ack_deadline| {
            acks += 1;
            assert!(Instant::now() <= ack_deadline + Duration::from_millis(80));
            isolated_before_ack =
                engine.lock().expect("engine").system().state() == SeatState::Quarantined;
        });
        assert!(!paused);
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(entered.load(Ordering::SeqCst), 1);
        assert_eq!(acks, 1);
        assert!(isolated_before_ack);
        assert_eq!(
            engine.lock().expect("engine").system().state(),
            SeatState::Quarantined
        );
        drop(release);
        thread::sleep(Duration::from_millis(20));
        assert_eq!(
            engine.lock().expect("engine").system().state(),
            SeatState::Quarantined
        );
    }

    #[test]
    fn a_late_stop_worker_cannot_disable_after_a_newer_session_enable() {
        let (release, block) = channel::<()>();
        let gate = Arc::new(Mutex::new(Some(block)));
        let entered = Arc::new(AtomicUsize::new(0));
        let calls = Arc::new(Mutex::new(Vec::new()));
        let enabled = Arc::new(AtomicBool::new(true));
        let engine = Arc::new(Mutex::new(
            Engine::new(
                EngineConfig::new(SeatConfig {
                    seat_id: 1,
                    outputs: vec![OutputConfig::standard("primary", 640, 480)],
                }),
                Arc::new(ManualClock::new(1)),
                Arc::new(StaticProcessVerifier::new()),
                CredentialSigner::new([1; 32], 1),
                Box::new(StallingBackend {
                    inner: HeadlessBackend::new(Arc::new(ManualClock::new(1))),
                    gate: gate.clone(),
                    entered: entered.clone(),
                    calls: calls.clone(),
                    enabled: enabled.clone(),
                }),
            )
            .expect("engine"),
        ));
        engine
            .lock()
            .expect("engine")
            .display_manager_ready(true, true);
        let deadline = Instant::now() + Duration::from_millis(80);
        let mut acks = 0usize;
        let paused = complete_platform_disable_without_manager(&engine, deadline, |_| acks += 1);
        assert!(!paused);
        assert_eq!(acks, 1);
        assert_eq!(entered.load(Ordering::SeqCst), 1);
        assert_eq!(
            engine.lock().expect("engine").system().state(),
            SeatState::Quarantined
        );
        // A newer Enabled commits its epoch under the Engine lock while the
        // stalled stop still holds the backend mutex, then waits for the
        // backend outside the Engine lock.
        let (begun_tx, begun_rx) = channel::<()>();
        let enable_engine = engine.clone();
        let enable = thread::spawn(move || {
            let (transition, backend) = {
                let mut guard = enable_engine.lock().expect("engine");
                (guard.begin_session_enable(), guard.backend_handle())
            };
            begun_tx.send(()).expect("signal begin");
            transition.run(&backend).expect("enable");
        });
        begun_rx.recv().expect("enable began");
        drop(release);
        enable.join().expect("enable thread");
        thread::sleep(Duration::from_millis(40));
        assert_eq!(
            calls.lock().expect("calls").clone(),
            vec!["stop", "enable"],
            "the stale disable must not follow the newer enable"
        );
        assert!(enabled.load(Ordering::SeqCst));
        assert_eq!(
            engine.lock().expect("engine").system().state(),
            SeatState::Quarantined
        );
        assert_eq!(acks, 1);
    }

    #[test]
    fn a_blocked_stop_does_not_hold_the_ack_deadline_behind_a_concurrent_enable() {
        let (release, block) = channel::<()>();
        let gate = Arc::new(Mutex::new(Some(block)));
        let entered = Arc::new(AtomicUsize::new(0));
        let calls = Arc::new(Mutex::new(Vec::new()));
        let enabled = Arc::new(AtomicBool::new(true));
        let engine = Arc::new(Mutex::new(
            Engine::new(
                EngineConfig::new(SeatConfig {
                    seat_id: 1,
                    outputs: vec![OutputConfig::standard("primary", 640, 480)],
                }),
                Arc::new(ManualClock::new(1)),
                Arc::new(StaticProcessVerifier::new()),
                CredentialSigner::new([1; 32], 1),
                Box::new(StallingBackend {
                    inner: HeadlessBackend::new(Arc::new(ManualClock::new(1))),
                    gate: gate.clone(),
                    entered: entered.clone(),
                    calls: calls.clone(),
                    enabled: enabled.clone(),
                }),
            )
            .expect("engine"),
        ));
        engine
            .lock()
            .expect("engine")
            .display_manager_ready(true, true);
        let deadline = Instant::now() + Duration::from_millis(80);
        let started = Instant::now();
        let helper_engine = engine.clone();
        let helper = thread::spawn(move || {
            let mut acks = 0usize;
            let mut isolated_before_ack = false;
            let paused = complete_platform_disable_without_manager(
                &helper_engine,
                deadline,
                |ack_deadline| {
                    acks += 1;
                    assert!(Instant::now() <= ack_deadline + Duration::from_millis(80));
                    isolated_before_ack = helper_engine.lock().expect("engine").system().state()
                        == SeatState::Quarantined;
                },
            );
            (paused, acks, isolated_before_ack)
        });
        // Wait until the stop worker is blocked inside the backend call, so the
        // concurrent enable genuinely contends for the backend mutex.
        while entered.load(Ordering::SeqCst) == 0 {
            thread::yield_now();
        }
        let (begun_tx, begun_rx) = channel::<()>();
        let enable_engine = engine.clone();
        let enable = thread::spawn(move || {
            let (transition, backend) = {
                let mut guard = enable_engine.lock().expect("engine");
                (guard.begin_session_enable(), guard.backend_handle())
            };
            begun_tx.send(()).expect("signal begin");
            transition.run(&backend).expect("enable");
        });
        begun_rx.recv().expect("enable began");
        // The stalled stop is released only after the deadline window, so a
        // path that waits on the backend under the Engine lock misses it.
        let release_timer = thread::spawn(move || {
            thread::sleep(Duration::from_millis(400));
            drop(release);
        });
        let (paused, acks, isolated_before_ack) = helper.join().expect("helper thread");
        assert!(!paused);
        assert!(
            started.elapsed() < Duration::from_millis(300),
            "stop deadline exceeded behind a concurrent enable: {:?}",
            started.elapsed()
        );
        assert_eq!(acks, 1);
        assert!(isolated_before_ack);
        enable.join().expect("enable thread");
        release_timer.join().expect("release timer");
        thread::sleep(Duration::from_millis(40));
        assert_eq!(
            calls.lock().expect("calls").clone(),
            vec!["stop", "enable"],
            "the newer enable must land after the stale stop, with no late disable"
        );
        assert!(enabled.load(Ordering::SeqCst));
        assert_eq!(
            engine.lock().expect("engine").system().state(),
            SeatState::Quarantined
        );
        assert_eq!(acks, 1);
    }
}

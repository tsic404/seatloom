//! Per-Seat lifecycle state machine.
//!
//! The Seat state is owned by the system control plane. Ordinary input opens
//! only after authentication, current producer/authorization and an actually
//! presented first frame. Retiring for lock/logout/switch-user first seals
//! input and only completes when trusted coverage and scanout stop are proven;
//! otherwise it stays retiring or quarantined and never reports completion.
//! Old-generation asynchronous results cannot change the current state.

use serde::Serialize;

use crate::removal::RemovalPhase;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SeatState {
    Checking,
    Greeter,
    Authenticating,
    Preparing,
    Desktop,
    Retiring,
    Locked,
    Recovering,
    Paused,
    Quarantined,
}

impl SeatState {
    pub fn label(self) -> &'static str {
        match self {
            SeatState::Checking => "checking",
            SeatState::Greeter => "greeter",
            SeatState::Authenticating => "authenticating",
            SeatState::Preparing => "preparing",
            SeatState::Desktop => "desktop",
            SeatState::Retiring => "retiring",
            SeatState::Locked => "locked",
            SeatState::Recovering => "recovering",
            SeatState::Paused => "paused",
            SeatState::Quarantined => "quarantined",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetireTarget {
    Locked,
    Greeter,
    Paused,
}

impl RetireTarget {
    pub fn state(self) -> SeatState {
        match self {
            RetireTarget::Locked => SeatState::Locked,
            RetireTarget::Greeter => SeatState::Greeter,
            RetireTarget::Paused => SeatState::Paused,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TransitionProof {
    pub trusted_coverage_proven: bool,
    pub stop_scan_proven: bool,
}

impl TransitionProof {
    pub fn complete(trusted_coverage_proven: bool, stop_scan_proven: bool) -> Self {
        TransitionProof {
            trusted_coverage_proven,
            stop_scan_proven,
        }
    }

    pub fn proven(self) -> bool {
        self.trusted_coverage_proven && self.stop_scan_proven
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirstFrameProof {
    pub hardware_flip: bool,
    pub output_generation_matches: bool,
    pub layout_generation_matches: bool,
    pub authorization_matches: bool,
    pub producer_active: bool,
}

impl FirstFrameProof {
    pub fn current(
        hardware_flip: bool,
        output_generation_matches: bool,
        layout_generation_matches: bool,
        authorization_matches: bool,
        producer_active: bool,
    ) -> Self {
        FirstFrameProof {
            hardware_flip,
            output_generation_matches,
            layout_generation_matches,
            authorization_matches,
            producer_active,
        }
    }

    pub fn complete(self) -> bool {
        self.hardware_flip
            && self.output_generation_matches
            && self.layout_generation_matches
            && self.authorization_matches
            && self.producer_active
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceResumeProof {
    pub device_reprobed: bool,
    pub new_device_generation: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorityRecoveryProof {
    pub device_verified: bool,
    pub login_verified: bool,
    pub presentation_verified: bool,
}

impl AuthorityRecoveryProof {
    pub fn complete(self) -> bool {
        self.device_verified && self.login_verified && self.presentation_verified
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResumeTarget {
    Greeter,
    Locked,
    Recovering,
}

impl ResumeTarget {
    fn state(self) -> SeatState {
        match self {
            ResumeTarget::Greeter => SeatState::Greeter,
            ResumeTarget::Locked => SeatState::Locked,
            ResumeTarget::Recovering => SeatState::Recovering,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleReason {
    InvalidState,
    MissingOutputProof,
    MissingOperatingScreen,
    AuthFailed,
    AuthIndeterminate,
    StaleGeneration,
    AuthorizationNotCurrent,
    ProducerInactive,
    ProducerLost,
    LoginInvalid,
    TrustedCoverageUnproven,
    StopScanUnproven,
    PreparationTimeout,
    VtYieldUnproven,
    DeviceNotReprobed,
    DeviceGenerationNotNewer,
    WorkerCrashed,
    CompilerCrashed,
    CompositorDisconnected,
    ControlPlaneLost,
    ControlPlaneRestored,
    AuthorityProofMissing,
    AuthorityRemoved,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifecycleStep {
    pub previous: SeatState,
    pub state: SeatState,
    pub seal_normal_input: bool,
    pub open_normal_input: bool,
    pub isolate_outputs: bool,
    pub requires_full_snapshot: bool,
    pub requires_trusted_ui: bool,
    pub create_challenge: bool,
    pub challenge_generation: Option<u32>,
    pub reason: Option<LifecycleReason>,
}

impl LifecycleStep {
    pub fn changed(&self) -> bool {
        self.previous != self.state
    }
}

#[derive(Debug, Clone)]
pub struct SeatLifecycle {
    seat_id: u64,
    state: SeatState,
    seat_generation: u32,
    layout_generation: u32,
    device_generation: u32,
    pause_generation: u64,
    effects_sealed: bool,
    challenge_generation: u32,
    attempt_generation: u32,
    producer_generation: u32,
    worker_generation: u32,
    compiler_generation: u32,
    authorized_login: Option<u64>,
    authorized_domain: Option<u64>,
    producer_ready: bool,
    first_frame_proven: bool,
    retire_target: Option<RetireTarget>,
    pending_resume: Option<PendingResume>,
    removal: Option<RemovalPhase>,
}

#[derive(Debug, Clone, Copy)]
struct PendingResume {
    target: ResumeTarget,
    device_generation: u32,
    layout_generation: u32,
}

impl SeatLifecycle {
    pub fn new(seat_id: u64) -> Self {
        SeatLifecycle {
            seat_id,
            state: SeatState::Checking,
            seat_generation: 1,
            layout_generation: 1,
            device_generation: 1,
            pause_generation: 0,
            effects_sealed: false,
            challenge_generation: 0,
            attempt_generation: 0,
            producer_generation: 0,
            worker_generation: 0,
            compiler_generation: 0,
            authorized_login: None,
            authorized_domain: None,
            producer_ready: false,
            first_frame_proven: false,
            retire_target: None,
            pending_resume: None,
            removal: None,
        }
    }

    pub fn seat_id(&self) -> u64 {
        self.seat_id
    }

    pub fn state(&self) -> SeatState {
        self.state
    }

    pub fn seat_generation(&self) -> u32 {
        self.seat_generation
    }

    pub fn layout_generation(&self) -> u32 {
        self.layout_generation
    }

    pub fn device_generation(&self) -> u32 {
        self.device_generation
    }

    pub fn pause_generation(&self) -> u64 {
        self.pause_generation
    }

    pub fn challenge_generation(&self) -> u32 {
        self.challenge_generation
    }

    pub fn attempt_generation(&self) -> u32 {
        self.attempt_generation
    }

    /// True while every effect commit must be withdrawn: a stop, isolation or
    /// authority loss advanced the pause generation and no safe surface has
    /// been published for the resumed device generation yet.
    pub fn effects_sealed(&self) -> bool {
        self.effects_sealed
    }

    /// Withdraw every pending effect without publishing a new state. The
    /// pause generation is the commit gate: a plan bound to the old value can
    /// no longer match, and every non-resume commit also refuses while the
    /// flag is set. Only a published safe surface or a fresh startup clears
    /// it.
    pub fn seal_effects(&mut self) -> u64 {
        self.pause_generation += 1;
        self.effects_sealed = true;
        self.pending_resume = None;
        self.pause_generation
    }

    pub fn producer_generation(&self) -> u32 {
        self.producer_generation
    }

    pub fn worker_generation(&self) -> u32 {
        self.worker_generation
    }

    pub fn compiler_generation(&self) -> u32 {
        self.compiler_generation
    }

    pub fn authorized_login(&self) -> Option<u64> {
        self.authorized_login
    }

    pub fn authorized_domain(&self) -> Option<u64> {
        self.authorized_domain
    }

    /// Pending retirement target, if the Seat is in `retiring`.
    pub fn retire_target(&self) -> Option<RetireTarget> {
        self.retire_target
    }

    pub fn producer_ready(&self) -> bool {
        self.producer_ready
    }

    pub fn first_frame_proven(&self) -> bool {
        self.first_frame_proven
    }

    /// Removal phase once device authority or authorized deletion accepted
    /// this Seat's removal. Old objects never leave this record.
    pub fn removal_phase(&self) -> Option<RemovalPhase> {
        self.removal
    }

    pub fn removal_pending(&self) -> bool {
        matches!(
            self.removal,
            Some(RemovalPhase::Retiring | RemovalPhase::Quarantined)
        )
    }

    /// A removed Seat's old object is permanently inoperable, including once
    /// its resources are reclaimed. No transition or recovery can reopen it.
    pub fn removal_terminal(&self) -> bool {
        self.removal.is_some()
    }

    pub fn removal_reclaimed(&self) -> bool {
        self.removal == Some(RemovalPhase::Reclaimed)
    }

    fn step(&self, previous: SeatState) -> LifecycleStep {
        LifecycleStep {
            previous,
            state: self.state,
            seal_normal_input: false,
            open_normal_input: false,
            isolate_outputs: false,
            requires_full_snapshot: false,
            requires_trusted_ui: false,
            create_challenge: false,
            challenge_generation: None,
            reason: None,
        }
    }

    fn invalid(&self, reason: LifecycleReason) -> LifecycleStep {
        let previous = self.state;
        let mut step = self.step(previous);
        step.reason = Some(reason);
        step
    }

    /// Initial verification of device, input, trusted backend, login
    /// authority and an actually presented safe surface with an operating
    /// screen. Missing output proof quarantines; a proven output without an
    /// operating screen stays checking without accepting credentials.
    pub fn device_authority_checked(
        &mut self,
        outputs_proven: bool,
        operating_screen_available: bool,
    ) -> LifecycleStep {
        if self.state != SeatState::Checking {
            return self.invalid(LifecycleReason::InvalidState);
        }
        let previous = self.state;
        let mut step = self.step(previous);
        if !outputs_proven {
            self.state = SeatState::Quarantined;
            step.requires_full_snapshot = true;
            step.reason = Some(LifecycleReason::MissingOutputProof);
        } else if operating_screen_available {
            self.state = SeatState::Greeter;
            self.effects_sealed = false;
            self.challenge_generation += 1;
            step.requires_trusted_ui = true;
            step.create_challenge = true;
            step.challenge_generation = Some(self.challenge_generation);
        } else {
            step.reason = Some(LifecycleReason::MissingOperatingScreen);
        }
        step.state = self.state;
        step
    }

    pub fn auth_started(&mut self) -> LifecycleStep {
        if self.state != SeatState::Greeter {
            return self.invalid(LifecycleReason::InvalidState);
        }
        let previous = self.state;
        let mut step = self.step(previous);
        self.attempt_generation += 1;
        self.challenge_generation += 1;
        self.state = SeatState::Authenticating;
        step.state = self.state;
        step.seal_normal_input = true;
        step.requires_trusted_ui = true;
        step.create_challenge = true;
        step.challenge_generation = Some(self.challenge_generation);
        step
    }

    pub fn auth_succeeded(&mut self, login_generation: u64, domain: u64) -> LifecycleStep {
        if self.state != SeatState::Authenticating {
            return self.invalid(LifecycleReason::InvalidState);
        }
        let previous = self.state;
        let mut step = self.step(previous);
        self.authorized_login = Some(login_generation);
        self.authorized_domain = Some(domain);
        self.producer_ready = false;
        self.first_frame_proven = false;
        self.state = SeatState::Preparing;
        step.state = self.state;
        step.requires_trusted_ui = true;
        step.requires_full_snapshot = true;
        step.seal_normal_input = true;
        step
    }

    /// Clear a login that was recorded but whose session launch was not
    /// committed. While paused it stays paused; other committed login states
    /// return to the Greeter without reviving the authorization.
    pub fn abort_authorization(&mut self) -> LifecycleStep {
        let previous = self.state;
        let mut step = self.step(previous);
        self.authorized_login = None;
        self.authorized_domain = None;
        self.producer_ready = false;
        self.first_frame_proven = false;
        self.pending_resume = None;
        // A removed Seat has no Greeter to return to: cleanup only withdraws
        // the attempt and never publishes a new challenge or state.
        if !self.removal_terminal()
            && !matches!(self.state, SeatState::Paused | SeatState::Quarantined)
        {
            self.challenge_generation += 1;
            self.state = SeatState::Greeter;
            step.create_challenge = true;
            step.challenge_generation = Some(self.challenge_generation);
        }
        step.seal_normal_input = true;
        step.requires_trusted_ui = true;
        step.requires_full_snapshot = true;
        step.state = self.state;
        step.reason = Some(LifecycleReason::AuthFailed);
        step
    }

    /// Clear the authorization of a login that never owned an accepted
    /// session without publishing any state. Used when a withdrawn session
    /// job's late result is reclaimed: cleanup must not move a Seat that has
    /// since been locked, resumed or isolated.
    pub fn withdraw_authorization(&mut self) {
        self.authorized_login = None;
        self.authorized_domain = None;
        self.pending_resume = None;
        self.producer_ready = false;
        self.first_frame_proven = false;
    }

    pub fn auth_failed(&mut self) -> LifecycleStep {
        if self.state != SeatState::Authenticating {
            return self.invalid(LifecycleReason::InvalidState);
        }
        let previous = self.state;
        let mut step = self.step(previous);
        self.authorized_login = None;
        self.authorized_domain = None;
        self.producer_ready = false;
        self.first_frame_proven = false;
        self.challenge_generation += 1;
        self.state = SeatState::Greeter;
        step.state = self.state;
        step.seal_normal_input = true;
        step.requires_trusted_ui = true;
        step.create_challenge = true;
        step.challenge_generation = Some(self.challenge_generation);
        step.reason = Some(LifecycleReason::AuthFailed);
        step
    }

    /// Rotate only the Greeter's form input challenge.
    ///
    /// This is the recovery step after a pre-authentication termination: it
    /// stays in `Greeter`, does not touch the authentication attempt
    /// generation, does not seal or open ordinary input, and requires the
    /// expected Seat generation as well as a still-current old input
    /// challenge. Any other state or binding returns an invalid step without
    /// mutating the Seat.
    pub fn rotate_greeter_challenge(
        &mut self,
        expected_seat_generation: u32,
        challenge_current: bool,
    ) -> LifecycleStep {
        if self.state != SeatState::Greeter {
            return self.invalid(LifecycleReason::InvalidState);
        }
        if self.effects_sealed
            || self.seat_generation != expected_seat_generation
            || !challenge_current
        {
            return self.invalid(LifecycleReason::StaleGeneration);
        }
        let previous = self.state;
        let mut step = self.step(previous);
        self.challenge_generation += 1;
        step.requires_trusted_ui = true;
        step.create_challenge = true;
        step.challenge_generation = Some(self.challenge_generation);
        step
    }

    /// Authentication service lost or outcome indeterminate: clean the
    /// attempt and enter recovery rather than accepting late results.
    pub fn auth_indeterminate(&mut self) -> LifecycleStep {
        if self.state != SeatState::Authenticating {
            return self.invalid(LifecycleReason::InvalidState);
        }
        let previous = self.state;
        let mut step = self.step(previous);
        self.authorized_login = None;
        self.authorized_domain = None;
        self.producer_ready = false;
        self.first_frame_proven = false;
        self.state = SeatState::Recovering;
        step.state = self.state;
        step.seal_normal_input = true;
        step.requires_trusted_ui = true;
        step.requires_full_snapshot = true;
        step.reason = Some(LifecycleReason::AuthIndeterminate);
        step
    }

    /// Producer became active. In recovery a still-valid login advances to
    /// preparing for a full snapshot and new first frame.
    pub fn producer_activated(&mut self, login_still_valid: bool) -> LifecycleStep {
        if self.effects_sealed {
            return self.invalid(LifecycleReason::StaleGeneration);
        }
        match self.state {
            SeatState::Preparing => {
                let previous = self.state;
                let mut step = self.step(previous);
                self.producer_ready = true;
                self.producer_generation += 1;
                step.seal_normal_input = true;
                step
            }
            SeatState::Recovering => {
                let previous = self.state;
                let mut step = self.step(previous);
                self.producer_generation += 1;
                self.producer_ready = true;
                if self.authorized_login.is_some() && login_still_valid {
                    self.state = SeatState::Preparing;
                    self.first_frame_proven = false;
                    step.requires_full_snapshot = true;
                    step.seal_normal_input = true;
                } else {
                    self.authorized_login = None;
                    self.authorized_domain = None;
                    self.producer_ready = false;
                    self.challenge_generation += 1;
                    self.state = SeatState::Greeter;
                    step.requires_trusted_ui = true;
                    step.create_challenge = true;
                    step.challenge_generation = Some(self.challenge_generation);
                    step.reason = Some(LifecycleReason::LoginInvalid);
                }
                step.state = self.state;
                step
            }
            _ => self.invalid(LifecycleReason::InvalidState),
        }
    }

    /// First frame with actual hardware flip evidence and matching current
    /// output/layout/authorization opens ordinary input and reaches desktop.
    pub fn first_frame_presented(&mut self, proof: FirstFrameProof) -> LifecycleStep {
        if self.effects_sealed {
            return self.invalid(LifecycleReason::StaleGeneration);
        }
        if self.state != SeatState::Preparing {
            let mut step = self.invalid(LifecycleReason::StaleGeneration);
            if self.state == SeatState::Desktop {
                step.reason = Some(LifecycleReason::StaleGeneration);
            }
            if self.state == SeatState::Greeter && self.authorized_login.is_none() {
                step.reason = Some(LifecycleReason::LoginInvalid);
            }
            return step;
        }
        let previous = self.state;
        if !proof.hardware_flip {
            let mut step = self.step(previous);
            step.reason = Some(LifecycleReason::StaleGeneration);
            return step;
        }
        if !proof.output_generation_matches || !proof.layout_generation_matches {
            let mut step = self.step(previous);
            step.reason = Some(LifecycleReason::StaleGeneration);
            return step;
        }
        if !proof.authorization_matches {
            let mut step = self.step(previous);
            step.reason = Some(LifecycleReason::AuthorizationNotCurrent);
            return step;
        }
        if !proof.producer_active || !self.producer_ready {
            let mut step = self.step(previous);
            step.seal_normal_input = true;
            step.reason = Some(LifecycleReason::ProducerInactive);
            return step;
        }
        let mut step = self.step(previous);
        self.state = SeatState::Desktop;
        self.first_frame_proven = true;
        step.state = self.state;
        step.open_normal_input = true;
        step
    }

    fn begin_retire(&mut self, target: RetireTarget, proof: TransitionProof) -> LifecycleStep {
        let previous = self.state;
        let mut step = self.step(previous);
        self.retire_target = Some(target);
        self.producer_ready = false;
        self.first_frame_proven = false;
        step.seal_normal_input = true;
        step.requires_trusted_ui = true;
        step.requires_full_snapshot = true;
        if proof.proven() {
            self.finish_retire_state(target, &mut step);
        } else {
            self.state = SeatState::Retiring;
            step.isolate_outputs = true;
            step.reason = Some(if !proof.trusted_coverage_proven {
                LifecycleReason::TrustedCoverageUnproven
            } else {
                LifecycleReason::StopScanUnproven
            });
        }
        step.state = self.state;
        step
    }

    fn finish_retire_state(&mut self, target: RetireTarget, step: &mut LifecycleStep) {
        self.state = target.state();
        self.retire_target = None;
        step.seal_normal_input = true;
        step.requires_trusted_ui = matches!(target, RetireTarget::Locked | RetireTarget::Greeter);
        match target {
            RetireTarget::Locked => {
                self.challenge_generation += 1;
                step.create_challenge = true;
                step.challenge_generation = Some(self.challenge_generation);
                step.requires_full_snapshot = true;
            }
            RetireTarget::Greeter => {
                self.authorized_login = None;
                self.authorized_domain = None;
                self.challenge_generation += 1;
                step.create_challenge = true;
                step.challenge_generation = Some(self.challenge_generation);
                step.requires_full_snapshot = true;
            }
            RetireTarget::Paused => {
                step.requires_full_snapshot = true;
            }
        }
    }

    pub fn lock(&mut self, proof: TransitionProof) -> LifecycleStep {
        if self.state != SeatState::Desktop {
            return self.invalid(LifecycleReason::InvalidState);
        }
        self.begin_retire(RetireTarget::Locked, proof)
    }

    pub fn logout(&mut self, proof: TransitionProof) -> LifecycleStep {
        if !matches!(self.state, SeatState::Desktop | SeatState::Locked) {
            return self.invalid(LifecycleReason::InvalidState);
        }
        self.begin_retire(RetireTarget::Greeter, proof)
    }

    pub fn switch_user(&mut self, proof: TransitionProof) -> LifecycleStep {
        if !matches!(self.state, SeatState::Desktop | SeatState::Locked) {
            return self.invalid(LifecycleReason::InvalidState);
        }
        self.begin_retire(RetireTarget::Locked, proof)
    }

    /// Complete a pending retirement once trusted coverage and scanout stop
    /// are actually proven. Without proof it remains retiring and isolated.
    pub fn complete_retire(&mut self, proof: TransitionProof) -> LifecycleStep {
        if self.state != SeatState::Retiring {
            return self.invalid(LifecycleReason::InvalidState);
        }
        let Some(target) = self.retire_target else {
            return self.invalid(LifecycleReason::InvalidState);
        };
        let previous = self.state;
        let mut step = self.step(previous);
        step.seal_normal_input = true;
        if proof.proven() {
            self.finish_retire_state(target, &mut step);
        } else {
            step.isolate_outputs = true;
            step.reason = Some(if !proof.trusted_coverage_proven {
                LifecycleReason::TrustedCoverageUnproven
            } else {
                LifecycleReason::StopScanUnproven
            });
        }
        step.state = self.state;
        step
    }

    /// Unlock requires a current Seat-bound challenge; a first frame under
    /// current authorization and lease is still required before desktop.
    pub fn unlock_authenticated(&mut self, challenge_current: bool) -> LifecycleStep {
        if self.state != SeatState::Locked {
            return self.invalid(LifecycleReason::InvalidState);
        }
        let previous = self.state;
        let mut step = self.step(previous);
        step.seal_normal_input = true;
        if challenge_current {
            self.first_frame_proven = false;
            self.producer_ready = false;
            self.state = SeatState::Preparing;
            step.state = self.state;
            step.requires_full_snapshot = true;
        } else {
            step.reason = Some(LifecycleReason::AuthFailed);
        }
        step
    }

    /// A rejected or cancelled unlock stays locked and gets a new challenge;
    /// the prior attempt can never be reused.
    pub fn unlock_failed(&mut self) -> LifecycleStep {
        if self.state != SeatState::Locked {
            return self.invalid(LifecycleReason::InvalidState);
        }
        let previous = self.state;
        let mut step = self.step(previous);
        step.seal_normal_input = true;
        step.requires_trusted_ui = true;
        self.challenge_generation += 1;
        step.create_challenge = true;
        step.challenge_generation = Some(self.challenge_generation);
        step.reason = Some(LifecycleReason::AuthFailed);
        step
    }

    pub fn preparation_timeout(&mut self, login_still_valid: bool) -> LifecycleStep {
        if self.state != SeatState::Preparing {
            return self.invalid(LifecycleReason::InvalidState);
        }
        let previous = self.state;
        let mut step = self.step(previous);
        step.seal_normal_input = true;
        self.producer_ready = false;
        self.first_frame_proven = false;
        if login_still_valid && self.authorized_login.is_some() {
            self.state = SeatState::Recovering;
            step.requires_trusted_ui = true;
            step.requires_full_snapshot = true;
        } else {
            self.authorized_login = None;
            self.authorized_domain = None;
            self.challenge_generation += 1;
            self.state = SeatState::Greeter;
            step.requires_trusted_ui = true;
            step.create_challenge = true;
            step.challenge_generation = Some(self.challenge_generation);
        }
        step.state = self.state;
        step.reason = Some(LifecycleReason::PreparationTimeout);
        step
    }

    pub fn producer_lost(&mut self, login_still_valid: bool) -> LifecycleStep {
        match self.state {
            SeatState::Desktop | SeatState::Preparing | SeatState::Recovering => {
                let previous = self.state;
                let mut step = self.step(previous);
                step.seal_normal_input = true;
                step.requires_trusted_ui = true;
                step.requires_full_snapshot = true;
                self.producer_ready = false;
                self.first_frame_proven = false;
                if login_still_valid && self.authorized_login.is_some() {
                    self.state = SeatState::Recovering;
                } else {
                    self.authorized_login = None;
                    self.authorized_domain = None;
                    self.challenge_generation += 1;
                    self.state = SeatState::Greeter;
                    step.create_challenge = true;
                    step.challenge_generation = Some(self.challenge_generation);
                }
                step.state = self.state;
                step.reason = Some(LifecycleReason::ProducerLost);
                step
            }
            SeatState::Locked
            | SeatState::Paused
            | SeatState::Quarantined
            | SeatState::Retiring => {
                let previous = self.state;
                let mut step = self.step(previous);
                step.seal_normal_input = true;
                self.producer_ready = false;
                step.reason = Some(LifecycleReason::ProducerLost);
                step
            }
            _ => self.invalid(LifecycleReason::InvalidState),
        }
    }

    pub fn compositor_disconnected(&mut self) -> LifecycleStep {
        if self.removal_terminal() {
            let previous = self.state;
            let mut step = self.step(previous);
            step.seal_normal_input = true;
            self.producer_generation += 1;
            self.producer_ready = false;
            self.first_frame_proven = false;
            step.reason = Some(LifecycleReason::CompositorDisconnected);
            return step;
        }
        match self.state {
            SeatState::Desktop
            | SeatState::Preparing
            | SeatState::Recovering
            | SeatState::Authenticating
            | SeatState::Retiring => {
                let previous = self.state;
                let mut step = self.step(previous);
                step.seal_normal_input = true;
                step.requires_trusted_ui = true;
                step.requires_full_snapshot = true;
                self.producer_generation += 1;
                self.producer_ready = false;
                self.first_frame_proven = false;
                if self.authorized_login.is_some() {
                    self.state = SeatState::Recovering;
                } else {
                    self.challenge_generation += 1;
                    self.state = SeatState::Greeter;
                    step.create_challenge = true;
                    step.challenge_generation = Some(self.challenge_generation);
                }
                step.state = self.state;
                step.reason = Some(LifecycleReason::CompositorDisconnected);
                step
            }
            SeatState::Locked | SeatState::Paused | SeatState::Quarantined => {
                let previous = self.state;
                let mut step = self.step(previous);
                step.seal_normal_input = true;
                self.producer_generation += 1;
                self.producer_ready = false;
                step.reason = Some(LifecycleReason::CompositorDisconnected);
                step
            }
            _ => self.invalid(LifecycleReason::InvalidState),
        }
    }

    pub fn vt_yield(&mut self, proof: TransitionProof) -> LifecycleStep {
        if self.removal_terminal()
            || matches!(self.state, SeatState::Paused | SeatState::Quarantined)
        {
            return self.invalid(LifecycleReason::InvalidState);
        }
        let previous = self.state;
        let mut step = self.step(previous);
        step.seal_normal_input = true;
        step.requires_trusted_ui = true;
        step.requires_full_snapshot = true;
        self.producer_ready = false;
        self.first_frame_proven = false;
        if proof.proven() {
            self.state = SeatState::Paused;
            step.isolate_outputs = false;
        } else {
            self.state = SeatState::Quarantined;
            step.isolate_outputs = true;
            step.reason = Some(if !proof.trusted_coverage_proven {
                LifecycleReason::TrustedCoverageUnproven
            } else {
                LifecycleReason::StopScanUnproven
            });
        }
        step.state = self.state;
        step
    }

    /// Accept device-resume proof and adopt the new device/layout generations
    /// without declaring the resumed target. The trusted-surface presentation
    /// happens before [`SeatLifecycle::vt_resume_finish`], so a failed safe
    /// frame cannot leave a Greeter or challenge already published.
    pub fn vt_resume_prepare(
        &mut self,
        proof: DeviceResumeProof,
        target: ResumeTarget,
    ) -> LifecycleStep {
        if self.state != SeatState::Paused {
            return self.invalid(LifecycleReason::InvalidState);
        }
        let previous = self.state;
        let mut step = self.step(previous);
        step.seal_normal_input = true;
        step.requires_full_snapshot = true;
        self.producer_ready = false;
        self.first_frame_proven = false;
        if !proof.device_reprobed {
            self.state = SeatState::Quarantined;
            self.pending_resume = None;
            step.isolate_outputs = true;
            step.reason = Some(LifecycleReason::DeviceNotReprobed);
        } else if proof.new_device_generation <= self.device_generation {
            self.state = SeatState::Quarantined;
            self.pending_resume = None;
            step.isolate_outputs = true;
            step.reason = Some(LifecycleReason::DeviceGenerationNotNewer);
        } else {
            self.device_generation = proof.new_device_generation;
            self.layout_generation += 1;
            self.pending_resume = Some(PendingResume {
                target,
                device_generation: self.device_generation,
                layout_generation: self.layout_generation,
            });
            step.requires_trusted_ui = true;
        }
        step.state = self.state;
        step
    }

    /// True while this exact device/layout generation still has an accepted,
    /// not-yet-published resume target.
    pub fn resume_is_pending(&self, target: ResumeTarget, device_generation: u32) -> bool {
        self.state == SeatState::Paused
            && self.pending_resume.is_some_and(|pending| {
                pending.target == target
                    && pending.device_generation == device_generation
                    && pending.device_generation == self.device_generation
                    && pending.layout_generation == self.layout_generation
            })
    }

    /// Device generation of an accepted resume that has not been published
    /// yet, if any.
    pub fn pending_resume_generation(&self) -> Option<u32> {
        self.pending_resume.map(|pending| pending.device_generation)
    }

    /// Re-decide the target of an accepted resume for the current login and
    /// producer facts without waiting for a second device event. The device and
    /// layout generations stay bound to the ticket that was actually proven.
    pub fn rebind_pending_resume(&mut self, target: ResumeTarget) -> bool {
        if self.state != SeatState::Paused {
            return false;
        }
        match self.pending_resume.as_mut() {
            Some(pending) => {
                pending.target = target;
                true
            }
            None => false,
        }
    }

    /// Publish the resumed target only after the safe surface is proven.
    pub fn vt_resume_finish(
        &mut self,
        target: ResumeTarget,
        device_generation: u32,
    ) -> LifecycleStep {
        if !self.resume_is_pending(target, device_generation) {
            return self.invalid(LifecycleReason::InvalidState);
        }
        self.pending_resume = None;
        self.effects_sealed = false;
        let previous = self.state;
        let mut step = self.step(previous);
        self.state = target.state();
        if matches!(target, ResumeTarget::Greeter) {
            self.authorized_login = None;
            self.authorized_domain = None;
        }
        step.requires_trusted_ui = true;
        if matches!(target, ResumeTarget::Greeter | ResumeTarget::Locked) {
            self.challenge_generation += 1;
            step.create_challenge = true;
            step.challenge_generation = Some(self.challenge_generation);
        }
        step.state = self.state;
        step
    }

    pub fn vt_resume(&mut self, proof: DeviceResumeProof, target: ResumeTarget) -> LifecycleStep {
        let prepare = self.vt_resume_prepare(proof, target);
        if prepare.state == SeatState::Paused && prepare.reason.is_none() {
            let mut finish = self.vt_resume_finish(target, self.device_generation);
            finish.seal_normal_input = prepare.seal_normal_input;
            finish.requires_full_snapshot = prepare.requires_full_snapshot;
            finish.isolate_outputs = prepare.isolate_outputs;
            finish
        } else {
            prepare
        }
    }

    pub fn hotplug(&mut self, layout_generation: u32) -> LifecycleStep {
        if self.removal_terminal()
            || matches!(
                self.state,
                SeatState::Paused | SeatState::Quarantined | SeatState::Checking
            )
        {
            return self.invalid(LifecycleReason::InvalidState);
        }
        let previous = self.state;
        let mut step = self.step(previous);
        if layout_generation <= self.layout_generation {
            step.reason = Some(LifecycleReason::StaleGeneration);
            return step;
        }
        self.layout_generation = layout_generation;
        step.requires_full_snapshot = true;
        if matches!(
            self.state,
            SeatState::Desktop | SeatState::Preparing | SeatState::Recovering
        ) {
            self.state = SeatState::Recovering;
            self.producer_ready = false;
            self.first_frame_proven = false;
            step.seal_normal_input = true;
            step.requires_trusted_ui = true;
            step.state = self.state;
        }
        step
    }

    pub fn suspend(&mut self) -> LifecycleStep {
        if self.removal_terminal() {
            return self.invalid(LifecycleReason::InvalidState);
        }
        let had_pending_resume = self.pending_resume.take().is_some();
        if self.state == SeatState::Paused && had_pending_resume {
            self.effects_sealed = true;
            self.pause_generation += 1;
            let previous = self.state;
            let mut step = self.step(previous);
            step.seal_normal_input = true;
            step.requires_trusted_ui = true;
            step.requires_full_snapshot = true;
            step.state = self.state;
            return step;
        }
        if matches!(self.state, SeatState::Paused | SeatState::Quarantined) {
            return self.invalid(LifecycleReason::InvalidState);
        }
        let previous = self.state;
        let mut step = self.step(previous);
        self.effects_sealed = true;
        self.pause_generation += 1;
        step.seal_normal_input = true;
        step.requires_trusted_ui = true;
        step.requires_full_snapshot = true;
        self.producer_ready = false;
        self.first_frame_proven = false;
        self.state = SeatState::Paused;
        step.state = self.state;
        step
    }

    pub fn resume(&mut self, proof: DeviceResumeProof, target: ResumeTarget) -> LifecycleStep {
        self.vt_resume(proof, target)
    }

    fn device_lost(&mut self) -> LifecycleStep {
        let previous = self.state;
        let mut step = self.step(previous);
        step.seal_normal_input = true;
        step.isolate_outputs = true;
        step.requires_trusted_ui = true;
        step.requires_full_snapshot = true;
        self.pending_resume = None;
        self.device_generation += 1;
        self.effects_sealed = true;
        self.pause_generation += 1;
        self.producer_ready = false;
        self.first_frame_proven = false;
        self.state = SeatState::Quarantined;
        if self.removal.is_some() {
            self.removal = Some(RemovalPhase::Quarantined);
        }
        step.state = self.state;
        step
    }

    pub fn gpu_reset(&mut self) -> LifecycleStep {
        self.device_lost()
    }

    pub fn device_reset(&mut self) -> LifecycleStep {
        self.device_lost()
    }

    pub fn worker_crashed(&mut self) -> LifecycleStep {
        let previous = self.state;
        let mut step = self.step(previous);
        self.worker_generation += 1;
        step.reason = Some(LifecycleReason::WorkerCrashed);
        step
    }

    pub fn compiler_crashed(&mut self) -> LifecycleStep {
        let previous = self.state;
        let mut step = self.step(previous);
        self.compiler_generation += 1;
        step.reason = Some(LifecycleReason::CompilerCrashed);
        step
    }

    /// Control plane lost: keep proven safe output only, otherwise isolate.
    /// No new grants or authorizations are possible while lost.
    pub fn control_plane_lost(&mut self, safe_state_proven: bool) -> LifecycleStep {
        let previous = self.state;
        let mut step = self.step(previous);
        step.seal_normal_input = true;
        self.pending_resume = None;
        self.pause_generation += 1;
        self.effects_sealed = true;
        self.producer_ready = false;
        self.first_frame_proven = false;
        // Removal never regresses to a resumable safe state: losing the
        // control plane while retiring quarantines the old resources.
        if safe_state_proven && !self.removal_terminal() {
            self.state = SeatState::Paused;
        } else {
            self.state = SeatState::Quarantined;
            if self.removal.is_some() && !self.removal_reclaimed() {
                self.removal = Some(RemovalPhase::Quarantined);
            }
            step.isolate_outputs = true;
        }
        step.state = self.state;
        step.reason = Some(LifecycleReason::ControlPlaneLost);
        step
    }

    /// Control plane restored: old grants, producers and sessions are not
    /// revived; the Seat restarts from checking under fresh authority proofs.
    pub fn control_plane_restored(&mut self) -> LifecycleStep {
        if self.removal_terminal()
            || !matches!(self.state, SeatState::Paused | SeatState::Quarantined)
        {
            return self.invalid(LifecycleReason::InvalidState);
        }
        let previous = self.state;
        let mut step = self.step(previous);
        step.seal_normal_input = true;
        step.requires_full_snapshot = true;
        self.authorized_login = None;
        self.authorized_domain = None;
        self.producer_ready = false;
        self.first_frame_proven = false;
        self.state = SeatState::Checking;
        step.state = self.state;
        step.reason = Some(LifecycleReason::ControlPlaneRestored);
        step
    }

    pub fn recover_from_quarantine(&mut self, proof: AuthorityRecoveryProof) -> LifecycleStep {
        // A removed Seat's old object stays inoperable; recovery applies only
        // to a fresh same-name Seat with its own reference and generation.
        if self.removal_terminal() || self.state != SeatState::Quarantined {
            return self.invalid(LifecycleReason::InvalidState);
        }
        let previous = self.state;
        let mut step = self.step(previous);
        step.seal_normal_input = true;
        step.requires_full_snapshot = true;
        if proof.complete() {
            self.state = SeatState::Checking;
            self.effects_sealed = false;
            step.state = self.state;
        } else {
            step.isolate_outputs = true;
            step.reason = Some(LifecycleReason::AuthorityProofMissing);
        }
        step
    }

    pub fn quarantine(&mut self) -> LifecycleStep {
        let previous = self.state;
        let mut step = self.step(previous);
        self.pending_resume = None;
        self.pause_generation += 1;
        self.effects_sealed = true;
        step.seal_normal_input = true;
        step.isolate_outputs = true;
        step.requires_full_snapshot = true;
        self.producer_ready = false;
        self.first_frame_proven = false;
        self.state = SeatState::Quarantined;
        if self.removal.is_some() && !self.removal_reclaimed() {
            self.removal = Some(RemovalPhase::Quarantined);
        }
        step.state = self.state;
        step
    }

    /// Step 1 of removal (C-87-R1): seal the gate and accept the removal.
    /// Every state accepts removal; a Seat that was already quarantined stays
    /// quarantined, all others enter internal `retiring`. The caller has
    /// already bound the removal to the current seat generation.
    pub fn accept_removal(&mut self) -> LifecycleStep {
        let previous = self.state;
        if self.removal.is_some() {
            return self.invalid(LifecycleReason::AuthorityRemoved);
        }
        let mut step = self.step(previous);
        let quarantined = previous == SeatState::Quarantined;
        self.removal = Some(if quarantined {
            RemovalPhase::Quarantined
        } else {
            RemovalPhase::Retiring
        });
        if !quarantined {
            self.state = SeatState::Retiring;
        }
        self.effects_sealed = true;
        self.pause_generation += 1;
        self.pending_resume = None;
        self.producer_ready = false;
        self.first_frame_proven = false;
        self.authorized_login = None;
        self.authorized_domain = None;
        self.retire_target = None;
        // Old challenges are invalid from the acceptance point; no new
        // challenge is published for a removed Seat.
        self.challenge_generation += 1;
        step.state = self.state;
        step.seal_normal_input = true;
        step.isolate_outputs = true;
        step.requires_full_snapshot = true;
        step.requires_trusted_ui = true;
        step.reason = Some(LifecycleReason::AuthorityRemoved);
        step
    }

    /// The safety budget expired without a safe replacement or stop-scan
    /// proof: the affected resources quarantine while accounting continues.
    pub fn removal_timeout(&mut self) -> LifecycleStep {
        if self.removal != Some(RemovalPhase::Retiring) {
            return self.invalid(LifecycleReason::InvalidState);
        }
        let previous = self.state;
        let mut step = self.step(previous);
        self.removal = Some(RemovalPhase::Quarantined);
        self.state = SeatState::Quarantined;
        self.effects_sealed = true;
        self.pending_resume = None;
        self.producer_ready = false;
        self.first_frame_proven = false;
        step.state = self.state;
        step.seal_normal_input = true;
        step.isolate_outputs = true;
        step.requires_full_snapshot = true;
        step.reason = Some(LifecycleReason::StopScanUnproven);
        step
    }

    /// All removal obligations are met: the Seat runtime resources may be
    /// recycled while the old accounting stays inoperable.
    pub fn mark_removal_reclaimed(&mut self) -> LifecycleStep {
        if !self.removal_pending() {
            return self.invalid(LifecycleReason::InvalidState);
        }
        let previous = self.state;
        let mut step = self.step(previous);
        self.removal = Some(RemovalPhase::Reclaimed);
        self.state = SeatState::Quarantined;
        self.effects_sealed = true;
        step.state = self.state;
        step.seal_normal_input = true;
        step.isolate_outputs = true;
        step.requires_full_snapshot = true;
        step.reason = Some(LifecycleReason::AuthorityRemoved);
        step
    }

    /// Re-confirm a same-name Seat under a newer generation (C-87-R6). The
    /// new Seat is a separate object and inherits no authorization from the
    /// removed one; old references stay bound to the old generation.
    pub fn reissue_generation(&mut self, previous_generation: u32) -> bool {
        if self.removal.is_some() || previous_generation < self.seat_generation {
            return false;
        }
        self.seat_generation = previous_generation + 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prepare_desktop(lifecycle: &mut SeatLifecycle) {
        let step = lifecycle.device_authority_checked(true, true);
        assert_eq!(step.state, SeatState::Greeter);
        assert!(step.requires_trusted_ui);
        let step = lifecycle.auth_started();
        assert_eq!(step.state, SeatState::Authenticating);
        assert!(step.seal_normal_input);
        let step = lifecycle.auth_succeeded(42, 7);
        assert_eq!(step.state, SeatState::Preparing);
        assert!(step.requires_full_snapshot);
        let step = lifecycle.producer_activated(true);
        assert_eq!(step.state, SeatState::Preparing);
        let proof = FirstFrameProof::current(true, true, true, true, true);
        let step = lifecycle.first_frame_presented(proof);
        assert_eq!(step.state, SeatState::Desktop);
        assert!(step.open_normal_input);
        assert!(lifecycle.first_frame_proven());
    }

    #[test]
    fn startup_requires_output_proof_and_operating_screen() {
        let mut lifecycle = SeatLifecycle::new(1);
        assert_eq!(lifecycle.state(), SeatState::Checking);
        let step = lifecycle.device_authority_checked(false, true);
        assert_eq!(step.state, SeatState::Quarantined);
        assert_eq!(step.reason, Some(LifecycleReason::MissingOutputProof));
        assert!(step.requires_full_snapshot);

        let mut lifecycle = SeatLifecycle::new(1);
        let step = lifecycle.device_authority_checked(true, false);
        assert_eq!(step.state, SeatState::Checking);
        assert_eq!(step.reason, Some(LifecycleReason::MissingOperatingScreen));
        assert!(!step.requires_trusted_ui);
        let step = lifecycle.device_authority_checked(true, true);
        assert_eq!(step.state, SeatState::Greeter);
        assert!(step.create_challenge);
        assert!(lifecycle.challenge_generation() > 0);
        assert_eq!(lifecycle.seat_generation(), 1);
        assert_eq!(lifecycle.seat_id(), 1);
        assert_eq!(lifecycle.layout_generation(), 1);
        assert_eq!(lifecycle.device_generation(), 1);
        assert_eq!(lifecycle.authorized_login(), None);
        assert_eq!(lifecycle.authorized_domain(), None);
        assert_eq!(
            lifecycle.device_authority_checked(true, true).reason,
            Some(LifecycleReason::InvalidState)
        );
        assert_eq!(
            lifecycle
                .first_frame_presented(FirstFrameProof::current(true, true, true, true, true))
                .state,
            SeatState::Greeter
        );
    }

    #[test]
    fn login_and_first_frame_are_the_only_route_to_desktop_input() {
        let mut lifecycle = SeatLifecycle::new(1);
        prepare_desktop(&mut lifecycle);
        assert!(lifecycle.producer_ready());
        assert!(lifecycle.first_frame_proven());
        assert_eq!(lifecycle.producer_generation(), 1);
        assert_eq!(lifecycle.attempt_generation(), 1);

        // Old generation or non-hardware evidence never opens input.
        let mut lifecycle = SeatLifecycle::new(1);
        lifecycle.device_authority_checked(true, true);
        lifecycle.auth_started();
        lifecycle.auth_succeeded(42, 7);
        lifecycle.producer_activated(true);
        let step = lifecycle
            .first_frame_presented(FirstFrameProof::current(false, true, true, true, true));
        assert_eq!(step.state, SeatState::Preparing);
        assert!(!step.open_normal_input);
        assert_eq!(step.reason, Some(LifecycleReason::StaleGeneration));
        let step = lifecycle
            .first_frame_presented(FirstFrameProof::current(true, false, true, true, true));
        assert_eq!(step.state, SeatState::Preparing);
        assert!(!step.open_normal_input);
        let step = lifecycle
            .first_frame_presented(FirstFrameProof::current(true, true, false, true, true));
        assert_eq!(step.state, SeatState::Preparing);
        let step = lifecycle
            .first_frame_presented(FirstFrameProof::current(true, true, true, false, true));
        assert_eq!(step.reason, Some(LifecycleReason::AuthorizationNotCurrent));
        let step = lifecycle
            .first_frame_presented(FirstFrameProof::current(true, true, true, true, false));
        assert_eq!(step.reason, Some(LifecycleReason::ProducerInactive));
        assert_eq!(lifecycle.state(), SeatState::Preparing);
        let step =
            lifecycle.first_frame_presented(FirstFrameProof::current(true, true, true, true, true));
        assert_eq!(step.state, SeatState::Desktop);
        assert!(step.open_normal_input);
        // Old-generation presented result after desktop changes nothing.
        let step = lifecycle
            .first_frame_presented(FirstFrameProof::current(true, false, true, true, true));
        assert_eq!(step.state, SeatState::Desktop);
        assert!(!step.open_normal_input);
        assert_eq!(step.reason, Some(LifecycleReason::StaleGeneration));

        // Authentication failure returns to greeter and clears binding.
        let mut lifecycle = SeatLifecycle::new(1);
        lifecycle.device_authority_checked(true, true);
        lifecycle.auth_started();
        let step = lifecycle.auth_failed();
        assert_eq!(step.state, SeatState::Greeter);
        assert!(step.seal_normal_input);
        assert!(step.create_challenge);
        assert_eq!(lifecycle.authorized_login(), None);
        let step = lifecycle.auth_started();
        assert!(step.challenge_generation.unwrap() > 1);
        let step = lifecycle.auth_indeterminate();
        assert_eq!(step.state, SeatState::Recovering);
        assert!(step.requires_full_snapshot);

        let mut lifecycle = SeatLifecycle::new(1);
        lifecycle.device_authority_checked(true, true);
        lifecycle.auth_started();
        lifecycle.auth_succeeded(42, 7);
        let step = lifecycle.preparation_timeout(true);
        assert_eq!(step.state, SeatState::Recovering);
        assert_eq!(step.reason, Some(LifecycleReason::PreparationTimeout));
        let step = lifecycle.producer_activated(false);
        assert_eq!(step.state, SeatState::Greeter);
        assert_eq!(step.reason, Some(LifecycleReason::LoginInvalid));
    }

    #[test]
    fn lock_logout_switch_require_coverage_and_stop_scan_proof() {
        let mut lifecycle = SeatLifecycle::new(1);
        prepare_desktop(&mut lifecycle);
        let unproven = TransitionProof::complete(true, false);
        let step = lifecycle.lock(unproven);
        assert_eq!(step.state, SeatState::Retiring);
        assert!(step.seal_normal_input);
        assert!(step.isolate_outputs);
        assert_eq!(step.reason, Some(LifecycleReason::StopScanUnproven));
        assert!(step.requires_trusted_ui);

        // Cannot report lock complete without proof; later proof completes it.
        let step = lifecycle.complete_retire(unproven);
        assert_eq!(step.state, SeatState::Retiring);
        assert!(step.isolate_outputs);
        let step = lifecycle.lock(TransitionProof::complete(true, true));
        assert_eq!(step.reason, Some(LifecycleReason::InvalidState));
        let step = lifecycle.complete_retire(TransitionProof::complete(true, true));
        assert_eq!(step.state, SeatState::Locked);
        assert!(!step.isolate_outputs);
        assert!(step.create_challenge);
        assert_eq!(
            step.challenge_generation,
            Some(lifecycle.challenge_generation())
        );

        // Locked flow: unlock needs a current challenge, then new first frame.
        let step = lifecycle.unlock_authenticated(false);
        assert_eq!(step.state, SeatState::Locked);
        assert_eq!(step.reason, Some(LifecycleReason::AuthFailed));
        let step = lifecycle.unlock_authenticated(true);
        assert_eq!(step.state, SeatState::Preparing);
        assert!(step.seal_normal_input);
        let step = lifecycle.producer_activated(true);
        assert_eq!(step.state, SeatState::Preparing);
        let step =
            lifecycle.first_frame_presented(FirstFrameProof::current(true, true, true, true, true));
        assert_eq!(step.state, SeatState::Desktop);

        // Logout with full proof clears login and returns to greeter.
        let step = lifecycle.logout(TransitionProof::complete(true, true));
        assert_eq!(step.state, SeatState::Greeter);
        assert_eq!(lifecycle.authorized_login(), None);
        assert_eq!(lifecycle.authorized_domain(), None);
        assert!(step.create_challenge);

        // Switch user without proof goes retiring, not desktop/locked.
        let mut lifecycle = SeatLifecycle::new(1);
        prepare_desktop(&mut lifecycle);
        let step = lifecycle.switch_user(TransitionProof::complete(false, true));
        assert_eq!(step.state, SeatState::Retiring);
        assert_eq!(step.reason, Some(LifecycleReason::TrustedCoverageUnproven));
        assert_eq!(
            lifecycle
                .complete_retire(TransitionProof::complete(true, false))
                .state,
            SeatState::Retiring
        );
        assert_eq!(
            lifecycle
                .complete_retire(TransitionProof::complete(true, true))
                .state,
            SeatState::Locked
        );
    }

    #[test]
    fn pause_generation_advances_on_stop_and_isolation() {
        let mut lifecycle = SeatLifecycle::new(1);
        let step = lifecycle.device_authority_checked(true, true);
        assert_eq!(step.state, SeatState::Greeter);
        let initial = lifecycle.pause_generation();
        let _ = lifecycle.suspend();
        assert!(lifecycle.pause_generation() > initial);
        let after_suspend = lifecycle.pause_generation();
        let _ = lifecycle.quarantine();
        assert!(lifecycle.pause_generation() > after_suspend);
        assert_eq!(lifecycle.state(), SeatState::Quarantined);
    }

    #[test]
    fn vt_yield_resume_and_suspend_require_new_device_generation() {
        let mut lifecycle = SeatLifecycle::new(1);
        prepare_desktop(&mut lifecycle);
        let old_device = lifecycle.device_generation();
        let old_layout = lifecycle.layout_generation();
        let step = lifecycle.vt_yield(TransitionProof::complete(false, false));
        assert_eq!(step.state, SeatState::Quarantined);
        assert!(step.isolate_outputs);
        assert!(step.seal_normal_input);
        assert!(step.requires_trusted_ui);

        // Resume from quarantine requires all authority proofs.
        let step = lifecycle.recover_from_quarantine(AuthorityRecoveryProof {
            device_verified: true,
            login_verified: false,
            presentation_verified: true,
        });
        assert_eq!(step.state, SeatState::Quarantined);
        assert_eq!(step.reason, Some(LifecycleReason::AuthorityProofMissing));
        let step = lifecycle.recover_from_quarantine(AuthorityRecoveryProof {
            device_verified: true,
            login_verified: true,
            presentation_verified: true,
        });
        assert_eq!(step.state, SeatState::Checking);
        let step = lifecycle.device_authority_checked(true, false);
        assert_eq!(step.state, SeatState::Checking);
        let step = lifecycle.device_authority_checked(true, true);
        assert_eq!(step.state, SeatState::Greeter);

        // A proven VT yield pauses; resume must never restore desktop input.
        let mut lifecycle = SeatLifecycle::new(1);
        prepare_desktop(&mut lifecycle);
        let step = lifecycle.vt_yield(TransitionProof::complete(true, true));
        assert_eq!(step.state, SeatState::Paused);
        assert!(!step.isolate_outputs);
        let step = lifecycle.vt_resume(
            DeviceResumeProof {
                device_reprobed: false,
                new_device_generation: old_device + 1,
            },
            ResumeTarget::Greeter,
        );
        assert_eq!(step.state, SeatState::Quarantined);
        assert_eq!(step.reason, Some(LifecycleReason::DeviceNotReprobed));

        let mut lifecycle = SeatLifecycle::new(1);
        prepare_desktop(&mut lifecycle);
        lifecycle.vt_yield(TransitionProof::complete(true, true));
        let step = lifecycle.vt_resume(
            DeviceResumeProof {
                device_reprobed: true,
                new_device_generation: old_device,
            },
            ResumeTarget::Locked,
        );
        assert_eq!(step.state, SeatState::Quarantined);
        assert_eq!(step.reason, Some(LifecycleReason::DeviceGenerationNotNewer));

        let mut lifecycle = SeatLifecycle::new(1);
        prepare_desktop(&mut lifecycle);
        lifecycle.vt_yield(TransitionProof::complete(true, true));
        let step = lifecycle.vt_resume(
            DeviceResumeProof {
                device_reprobed: true,
                new_device_generation: old_device + 1,
            },
            ResumeTarget::Recovering,
        );
        assert_eq!(step.state, SeatState::Recovering);
        assert!(step.requires_full_snapshot);
        assert!(step.seal_normal_input);
        assert_eq!(lifecycle.device_generation(), old_device + 1);
        assert!(lifecycle.layout_generation() > old_layout);

        // Suspend enters paused and restore requires reprobe with new gen.
        let mut lifecycle = SeatLifecycle::new(1);
        prepare_desktop(&mut lifecycle);
        let step = lifecycle.suspend();
        assert_eq!(step.state, SeatState::Paused);
        let step = lifecycle.resume(
            DeviceResumeProof {
                device_reprobed: true,
                new_device_generation: old_device + 1,
            },
            ResumeTarget::Greeter,
        );
        assert_eq!(step.state, SeatState::Greeter);
        assert!(step.create_challenge);
    }

    #[test]
    fn suspend_cancels_pending_resume_and_stale_finish_cannot_publish() {
        let mut lifecycle = SeatLifecycle::new(1);
        prepare_desktop(&mut lifecycle);
        lifecycle.vt_yield(TransitionProof::complete(true, true));
        let base = lifecycle.device_generation();
        let prepare = lifecycle.vt_resume_prepare(
            DeviceResumeProof {
                device_reprobed: true,
                new_device_generation: base + 1,
            },
            ResumeTarget::Greeter,
        );
        assert_eq!(prepare.state, SeatState::Paused);
        let first_generation = lifecycle.device_generation();
        let challenge = lifecycle.challenge_generation();
        let suspended = lifecycle.suspend();
        assert_eq!(suspended.state, SeatState::Paused);
        assert!(suspended.requires_full_snapshot);
        let late = lifecycle.vt_resume_finish(ResumeTarget::Greeter, first_generation);
        assert_eq!(late.state, SeatState::Paused);
        assert_eq!(late.reason, Some(LifecycleReason::InvalidState));
        assert_eq!(lifecycle.state(), SeatState::Paused);
        assert_eq!(lifecycle.challenge_generation(), challenge);

        let fresh = lifecycle.vt_resume_prepare(
            DeviceResumeProof {
                device_reprobed: true,
                new_device_generation: base + 2,
            },
            ResumeTarget::Greeter,
        );
        assert_eq!(fresh.state, SeatState::Paused);
        let second_generation = lifecycle.device_generation();
        let stale = lifecycle.vt_resume_finish(ResumeTarget::Greeter, first_generation);
        assert_eq!(stale.state, SeatState::Paused);
        assert_eq!(stale.reason, Some(LifecycleReason::InvalidState));
        let finished = lifecycle.vt_resume_finish(ResumeTarget::Greeter, second_generation);
        assert_eq!(finished.state, SeatState::Greeter);
        assert_eq!(finished.challenge_generation, Some(challenge + 1));
    }

    #[test]
    fn hotplug_device_reset_worker_and_control_plane_recovery() {
        let mut lifecycle = SeatLifecycle::new(1);
        prepare_desktop(&mut lifecycle);
        let old_layout = lifecycle.layout_generation();
        let step = lifecycle.hotplug(old_layout + 1);
        assert_eq!(step.state, SeatState::Recovering);
        assert!(step.seal_normal_input);
        assert!(step.requires_full_snapshot);
        assert_eq!(step.reason, None);
        assert!(!lifecycle.producer_ready());
        let step = lifecycle.producer_activated(true);
        assert_eq!(step.state, SeatState::Preparing);
        let step =
            lifecycle.first_frame_presented(FirstFrameProof::current(true, true, true, true, true));
        assert_eq!(step.state, SeatState::Desktop);
        let step = lifecycle.hotplug(old_layout + 1);
        assert_eq!(step.reason, Some(LifecycleReason::StaleGeneration));
        assert_eq!(step.state, SeatState::Desktop);

        // Worker/compiler crash never changes seat ownership or state.
        let producer_before = lifecycle.producer_generation();
        let step = lifecycle.worker_crashed();
        assert_eq!(step.state, SeatState::Desktop);
        assert_eq!(step.reason, Some(LifecycleReason::WorkerCrashed));
        assert_eq!(lifecycle.worker_generation(), 1);
        let step = lifecycle.compiler_crashed();
        assert_eq!(step.state, SeatState::Desktop);
        assert_eq!(step.reason, Some(LifecycleReason::CompilerCrashed));
        assert_eq!(lifecycle.compiler_generation(), 1);
        assert_eq!(lifecycle.producer_generation(), producer_before);

        // GPU reset quarantines and discards current authority; recovery
        // requires all three independent proofs, then starts over.
        let old_device = lifecycle.device_generation();
        let step = lifecycle.gpu_reset();
        assert_eq!(step.state, SeatState::Quarantined);
        assert!(step.isolate_outputs);
        assert_eq!(lifecycle.device_generation(), old_device + 1);
        let step = lifecycle.recover_from_quarantine(AuthorityRecoveryProof {
            device_verified: true,
            login_verified: true,
            presentation_verified: true,
        });
        assert_eq!(step.state, SeatState::Checking);

        // Device reset and compositor disconnect seal input; old results
        // cannot reopen desktop.
        let mut lifecycle = SeatLifecycle::new(1);
        prepare_desktop(&mut lifecycle);
        let step = lifecycle.compositor_disconnected();
        assert_eq!(step.state, SeatState::Recovering);
        assert!(step.seal_normal_input);
        assert!(step.requires_full_snapshot);
        assert!(step.requires_trusted_ui);
        let step = lifecycle.producer_activated(true);
        assert_eq!(step.state, SeatState::Preparing);
        let step =
            lifecycle.first_frame_presented(FirstFrameProof::current(true, true, true, true, true));
        assert_eq!(step.state, SeatState::Desktop);

        let step = lifecycle.producer_lost(true);
        assert_eq!(step.state, SeatState::Recovering);
        assert_eq!(step.reason, Some(LifecycleReason::ProducerLost));
        let step = lifecycle.producer_lost(false);
        assert_eq!(step.state, SeatState::Greeter);
        assert!(step.create_challenge);

        let step = lifecycle.device_reset();
        assert_eq!(step.state, SeatState::Quarantined);
        assert!(step.isolate_outputs);

        // Control plane loss with proven safe state pauses; without proof it
        // quarantines. Restore returns to checking without reviving old auth.
        let mut lifecycle = SeatLifecycle::new(1);
        prepare_desktop(&mut lifecycle);
        let step = lifecycle.control_plane_lost(true);
        assert_eq!(step.state, SeatState::Paused);
        assert!(step.seal_normal_input);
        let step = lifecycle.control_plane_restored();
        assert_eq!(step.state, SeatState::Checking);
        assert_eq!(lifecycle.authorized_login(), None);
        assert!(step.requires_full_snapshot);

        let mut lifecycle = SeatLifecycle::new(1);
        prepare_desktop(&mut lifecycle);
        let step = lifecycle.control_plane_lost(false);
        assert_eq!(step.state, SeatState::Quarantined);
        assert!(step.isolate_outputs);
        assert_eq!(
            lifecycle.control_plane_restored().reason,
            Some(LifecycleReason::ControlPlaneRestored)
        );
        assert_eq!(lifecycle.quarantine().state, SeatState::Quarantined);
    }
}

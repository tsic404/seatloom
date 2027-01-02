//! System-side Seat coordination: lifecycle, input routing, trusted UI,
//! the end-point write gate and the redacted diagnostic trace.
//!
//! One `SystemSeat` owns those facts for a Seat so every lifecycle event is
//! applied in one place: input is sealed or opened, affected outputs are
//! quarantined, trusted coverage is re-evaluated, and the transition is
//! recorded in the versioned trace. The control plane keeps producer,
//! authorization and buffer facts; it calls into this coordinator rather than
//! duplicating any of them.

use std::collections::HashMap;
use std::sync::Arc;

use serde::Serialize;

use crate::diagnostic::{
    DiagnosticTrace, EvidenceKind, TraceError, TraceEvent, TraceName, TraceResult,
    DEFAULT_TRACE_CAPACITY,
};
use crate::input::{DropReason, InputEvent, InputRouter, RouteDecision};
use crate::lifecycle::{
    AuthorityRecoveryProof, DeviceResumeProof, FirstFrameProof, LifecycleReason, LifecycleStep,
    ResumeTarget, SeatLifecycle, SeatState, TransitionProof,
};
use crate::model::{Clock, SystemClock};
use crate::presentation::PresentationPath;
use crate::trusted_ui::{
    TrustedLayer, TrustedLayerSpec, TrustedRequirement, TrustedUiError, TrustedUiState,
};
use crate::write_gate::{QuarantineReason, WriteGate, WriteGateError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct OutputHandle {
    pub output_id: u64,
    pub output_generation: u32,
}

/// Producer facts the Seat needs when it opens ordinary input. They come from
/// the control plane's current Domain authorization, not from the Seat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteFacts {
    pub domain: u64,
    pub producer_id: u64,
    pub authorization_generation: u32,
}

/// Facts the control plane derives for a replacement renderer frame. A
/// recovery candidate is admitted only when the source instance is the
/// current renderer generation and the frame is a full-output frame in the
/// ordinary desktop state; an earlier candidate of the same domain cannot use
/// this path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryFrameFacts {
    pub expected_renderer_generation: u64,
    pub frame_renderer_generation: u64,
    pub source_authorized: bool,
    pub full_coverage: bool,
}

pub struct HostRecoveryFrameFacts {
    pub expected_host_generation: [u8; 16],
    pub frame_host_generation: [u8; 16],
    pub source_authorized: bool,
    pub full_coverage: bool,
}

impl RouteFacts {
    pub fn none() -> Self {
        RouteFacts {
            domain: 0,
            producer_id: 0,
            authorization_generation: 0,
        }
    }
}

pub struct SystemSeat {
    seat_id: u64,
    lifecycle: SeatLifecycle,
    router: InputRouter,
    trusted: TrustedUiState,
    gate: WriteGate,
    candidate_rights: HashMap<u64, bool>,
    trace: DiagnosticTrace,
    outputs: Vec<OutputHandle>,
    clock: Arc<dyn Clock>,
    trace_id: u64,
}

impl SystemSeat {
    pub fn new(seat_id: u64, outputs: Vec<OutputHandle>) -> Self {
        Self::with_clock(seat_id, outputs, Arc::new(SystemClock))
    }

    pub fn with_clock(seat_id: u64, outputs: Vec<OutputHandle>, clock: Arc<dyn Clock>) -> Self {
        SystemSeat {
            seat_id,
            lifecycle: SeatLifecycle::new(seat_id),
            router: InputRouter::new(),
            trusted: TrustedUiState::new(),
            gate: WriteGate::new(),
            candidate_rights: HashMap::new(),
            trace: DiagnosticTrace::new(DEFAULT_TRACE_CAPACITY),
            outputs,
            clock,
            trace_id: 1,
        }
    }

    pub fn seat_id(&self) -> u64 {
        self.seat_id
    }

    pub fn state(&self) -> SeatState {
        self.lifecycle.state()
    }

    pub fn lifecycle(&self) -> &SeatLifecycle {
        &self.lifecycle
    }

    /// Retirement target requested by the current `retiring` transition.
    pub fn retire_target(&self) -> Option<crate::lifecycle::RetireTarget> {
        self.lifecycle.retire_target()
    }

    pub fn outputs(&self) -> &[OutputHandle] {
        &self.outputs
    }

    pub fn output_handle(&self, output_id: u64) -> Option<OutputHandle> {
        self.outputs
            .iter()
            .copied()
            .find(|output| output.output_id == output_id)
    }

    pub fn device_generation(&self) -> u32 {
        self.lifecycle.device_generation()
    }

    pub fn trace(&self) -> &DiagnosticTrace {
        &self.trace
    }

    pub fn trace_json(&self) -> String {
        self.trace.events_json()
    }

    pub fn next_trace_id(&mut self) -> u64 {
        let id = self.trace_id;
        self.trace_id += 1;
        id
    }

    pub fn record_event(&mut self, event: TraceEvent) -> Result<(), TraceError> {
        self.trace.record(event)
    }

    pub fn is_normal_input_sealed(&self) -> bool {
        self.router.is_normal_sealed(self.seat_id)
    }

    pub fn route_generation(&self) -> u32 {
        self.router.route_generation(self.seat_id)
    }

    pub fn first_frame_proven(&self) -> bool {
        self.lifecycle.first_frame_proven()
    }

    pub fn candidate_rights_open(&self, domain: u64) -> bool {
        self.candidate_rights.get(&domain).copied().unwrap_or(true)
    }

    /// Renderer loss closes the candidate gate immediately; ordinary input is
    /// sealed separately by the caller.
    pub fn withdraw_candidates(&mut self, domain: u64) {
        self.candidate_rights.insert(domain, false);
    }

    /// A replacement renderer generation admitted by system supervision may
    /// submit its full-scene replay through the candidate gate; ordinary
    /// input stays sealed until the presented frame matches host geometry.
    pub fn reopen_candidate_rights(&mut self, domain: u64) {
        self.candidate_rights.insert(domain, true);
    }

    /// Reopen the ordinary route for the current producer after a replacement
    /// renderer presented a matching full frame.
    pub fn reopen_normal_route(
        &mut self,
        domain: u64,
        producer_id: u64,
        authorization_generation: u32,
    ) {
        self.router.open_normal_route(
            self.seat_id,
            self.lifecycle.seat_generation(),
            domain,
            producer_id,
            authorization_generation,
        );
    }

    pub fn active_route_producer(&self) -> Option<(u64, u64)> {
        self.router.active_producer(self.seat_id)
    }

    pub fn bind_device(&mut self, device_id: u64, device_generation: u32) {
        self.router
            .bind_device(device_id, self.seat_id, device_generation);
    }

    pub fn unbind_device(&mut self, device_id: u64) -> bool {
        self.router.unbind_device(device_id)
    }

    fn now(&self) -> u64 {
        self.clock.mono_ns()
    }

    fn emit(&mut self, event: TraceEvent) -> Result<(), TraceError> {
        self.trace_id += 1;
        self.trace.record(event)
    }

    fn seat_event(&self, name: TraceName, result: TraceResult) -> TraceEvent {
        TraceEvent::new(self.now(), self.trace_id, name)
            .with_seat_alias(&format!("seat{}", self.seat_id))
            .with_result(result)
    }

    pub(crate) fn show_trusted_layer(
        &mut self,
        output_id: u64,
        output_generation: u32,
        spec: TrustedLayerSpec,
    ) -> Result<TrustedLayer, TrustedUiError> {
        let layer = self
            .trusted
            .show_layer(output_id, output_generation, spec)?;
        let event = TraceEvent::new(self.now(), self.trace_id, TraceName::TrustedLayerShown)
            .with_output(output_id, output_generation, None)
            .with_transition("authorized")
            .with_result(TraceResult::Ok)
            .with_evidence(EvidenceKind::ProtocolAck);
        let _ = self.emit(event);
        Ok(layer)
    }

    pub fn hide_trusted_layer(&mut self, output_id: u64, layer_id: u64) -> Option<TrustedLayer> {
        let layer = self.trusted.hide_layer(output_id, layer_id)?;
        let event = TraceEvent::new(self.now(), self.trace_id, TraceName::TrustedLayerHidden)
            .with_output(output_id, layer.output_generation, None)
            .with_transition("authorized")
            .with_result(TraceResult::Ok);
        let _ = self.emit(event);
        Some(layer)
    }

    pub(crate) fn confirm_trusted_displayed(
        &mut self,
        output_id: u64,
        output_generation: u32,
        layer_ids: &[u64],
    ) -> bool {
        self.trusted
            .confirm_displayed(output_id, output_generation, layer_ids)
    }

    /// Remove every trusted layer of one kind across outputs. Used when the
    /// single Greeter or lock view closes.
    pub fn hide_trusted_kind(&mut self, kind: crate::trusted_ui::TrustedLayerKind) -> usize {
        let removed = self.trusted.hide_kind_globally(kind);
        if removed > 0 {
            let event = TraceEvent::new(self.now(), self.trace_id, TraceName::TrustedLayerHidden)
                .with_transition("authorized")
                .with_result(TraceResult::Ok);
            let _ = self.emit(event);
        }
        removed
    }

    pub fn trusted_coverage_proven(&self, output_id: u64, output_generation: u32) -> bool {
        self.trusted.proven_coverage(output_id, output_generation)
    }

    pub fn trusted_layers(&self, output_id: u64) -> Vec<&TrustedLayer> {
        self.trusted.layers(output_id)
    }

    pub fn trusted_requirement(&self, output_id: u64) -> TrustedRequirement {
        self.trusted.requirement(output_id)
    }

    /// Current trusted challenge bound on this Seat, if any.
    pub fn trusted_challenge(&self) -> Option<(u64, u32)> {
        self.router.active_trusted_challenge(self.seat_id)
    }

    /// Re-decide the pending resume target from current authority facts
    /// without waiting for another device event.
    pub fn rebind_pending_resume(&mut self, target: crate::lifecycle::ResumeTarget) -> bool {
        self.lifecycle.rebind_pending_resume(target)
    }

    pub fn quarantine_output(
        &mut self,
        output_id: u64,
        output_generation: u32,
        reason: QuarantineReason,
    ) {
        self.gate.quarantine(output_id, output_generation, reason);
        let event = TraceEvent::new(self.now(), self.trace_id, TraceName::OutputQuarantined)
            .with_output(output_id, output_generation, None)
            .with_transition("quarantined")
            .with_result(TraceResult::Quarantined);
        let _ = self.emit(event);
    }

    pub fn is_output_quarantined(&self, output_id: u64, output_generation: u32) -> bool {
        self.gate.is_quarantined(output_id, output_generation)
    }

    pub fn quarantine_reason(
        &self,
        output_id: u64,
        output_generation: u32,
    ) -> Option<QuarantineReason> {
        self.gate.quarantine_reason(output_id, output_generation)
    }

    /// Re-probe an output into a newer generation. Only a new generation
    /// clears quarantine; the old generation stays isolated.
    pub fn reprobe_output(&mut self, output_id: u64, new_generation: u32) -> bool {
        let Some(index) = self
            .outputs
            .iter()
            .position(|output| output.output_id == output_id)
        else {
            return false;
        };
        if new_generation <= self.outputs[index].output_generation {
            return false;
        }
        self.outputs[index].output_generation = new_generation;
        self.gate.release_generation(output_id, new_generation);
        self.trusted.invalidate_output(output_id, new_generation);
        let event = TraceEvent::new(self.now(), self.trace_id, TraceName::OutputReprobed)
            .with_output(output_id, new_generation, None)
            .with_transition("authorized")
            .with_result(TraceResult::Ok);
        let _ = self.emit(event);
        true
    }

    pub fn admit_frame(
        &self,
        output_id: u64,
        output_generation: u32,
        path: PresentationPath,
        domain: u64,
    ) -> Result<(), WriteGateError> {
        if !self.candidate_rights_open(domain) {
            return Err(WriteGateError::CandidateRevoked);
        }
        self.admit_trusted_frame(output_id, output_generation, path)
    }

    /// Protected first-frame entry for a replacement renderer generation.
    /// Ordinary candidates remain withdrawn. The admission itself verifies
    /// that the frame came from the current replacement renderer, carries a
    /// current authorized source and covers the full output, and that the
    /// seat is in the ordinary desktop state. Only then does the trusted and
    /// quarantine gate run.
    pub fn admit_recovery_frame(
        &self,
        output_id: u64,
        output_generation: u32,
        path: PresentationPath,
        facts: &RecoveryFrameFacts,
    ) -> Result<(), WriteGateError> {
        if self.state() != SeatState::Desktop
            || facts.expected_renderer_generation == 0
            || facts.frame_renderer_generation != facts.expected_renderer_generation
            || !facts.source_authorized
            || !facts.full_coverage
        {
            return Err(WriteGateError::CandidateRevoked);
        }
        self.admit_trusted_frame(output_id, output_generation, path)
    }

    /// Protected C-R9 replacement-host entry. A lost domain keeps ordinary
    /// candidates withdrawn; only a full frame bound to the replacement
    /// host generation may pass while the Seat is Preparing or Desktop. A
    /// locked or not-yet-replaced seat stays closed.
    pub fn admit_host_recovery_frame(
        &self,
        output_id: u64,
        output_generation: u32,
        path: PresentationPath,
        facts: &HostRecoveryFrameFacts,
    ) -> Result<(), WriteGateError> {
        if !matches!(self.state(), SeatState::Preparing | SeatState::Desktop)
            || facts.expected_host_generation == [0u8; 16]
            || facts.frame_host_generation != facts.expected_host_generation
            || !facts.source_authorized
            || !facts.full_coverage
        {
            return Err(WriteGateError::CandidateRevoked);
        }
        self.admit_trusted_frame(output_id, output_generation, path)
    }

    fn admit_trusted_frame(
        &self,
        output_id: u64,
        output_generation: u32,
        path: PresentationPath,
    ) -> Result<(), WriteGateError> {
        let requirement = self.trusted.requirement(output_id);
        self.gate
            .admit(output_id, output_generation, path, &requirement)
    }

    /// Seal ordinary input immediately while keeping the trusted challenge
    /// path independently controlled. Used when authorization is revoked.
    pub fn seal_input(&mut self) {
        self.router.seal_normal(self.seat_id);
        let event = self
            .seat_event(TraceName::InputSealed, TraceResult::Sealed)
            .with_transition("sealed");
        let _ = self.emit(event);
    }

    /// Withdraw every pending effect without publishing a new state: the pause
    /// generation advances and ordinary input seals. The display manager calls
    /// this at its stop entry, before it can prove stopped scanout; only a
    /// published safe surface or a fresh startup clears the gate.
    pub fn seal_effects(&mut self) -> u64 {
        let generation = self.lifecycle.seal_effects();
        // The trusted challenge is an entry, not a layer: withdraw it in the
        // same seal so no queued trusted input survives the stop gate.
        let _ = self.router.clear_trusted_challenge(self.seat_id);
        self.seal_input();
        generation
    }

    /// Seal the ordinary route only when its active producer belongs to the
    /// affected domain.
    pub fn seal_domain_route(&mut self, domain: u64) {
        if self
            .router
            .seal_domain_route(self.seat_id, domain)
            .is_some()
        {
            let event = self
                .seat_event(TraceName::InputSealed, TraceResult::Sealed)
                .with_transition("sealed");
            let _ = self.emit(event);
        }
    }

    pub fn route_input(&mut self, event: &InputEvent) -> RouteDecision {
        let decision = self.router.route(event);
        let (name, result, transition) = match &decision {
            RouteDecision::Routed(_) => (TraceName::InputRouted, TraceResult::Ok, "routed"),
            RouteDecision::Dropped(reason) => (
                TraceName::InputDropped,
                TraceResult::Dropped,
                match reason {
                    DropReason::StaleRouteGeneration
                    | DropReason::StaleSeatGeneration
                    | DropReason::StaleDeviceGeneration
                    | DropReason::StaleAuthorization
                    | DropReason::StaleChallengeGeneration => "stale_generation",
                    _ => "sealed",
                },
            ),
        };
        let trace = TraceEvent::new(self.now(), self.trace_id, name)
            .with_seat_alias(&format!("seat{}", self.seat_id))
            .with_transition(transition)
            .with_result(result);
        let _ = self.emit(trace);
        decision
    }

    fn apply(&mut self, step: LifecycleStep, facts: RouteFacts) -> LifecycleStep {
        if step.seal_normal_input {
            self.router.seal_normal(self.seat_id);
            let event = self
                .seat_event(TraceName::InputSealed, TraceResult::Sealed)
                .with_transition("sealed");
            let _ = self.emit(event);
        }
        let clear_trusted = matches!(
            step.state,
            SeatState::Checking
                | SeatState::Preparing
                | SeatState::Recovering
                | SeatState::Retiring
                | SeatState::Desktop
                | SeatState::Paused
                | SeatState::Quarantined
        ) || step.open_normal_input
            || step.create_challenge
            || step.isolate_outputs
            || step.requires_full_snapshot
            || matches!(
                step.reason,
                Some(LifecycleReason::AuthFailed | LifecycleReason::AuthIndeterminate)
            );
        if clear_trusted {
            self.router.clear_trusted_challenge(self.seat_id);
        }
        if step.open_normal_input {
            self.router.open_normal_route(
                self.seat_id,
                self.lifecycle.seat_generation(),
                facts.domain,
                facts.producer_id,
                facts.authorization_generation,
            );
        }
        if step.create_challenge {
            let generation = self.lifecycle.challenge_generation();
            self.router.bind_trusted_challenge(
                self.seat_id,
                self.lifecycle.seat_generation(),
                u64::from(generation),
                generation,
            );
        }
        if step.isolate_outputs {
            let reason = match step.reason {
                Some(LifecycleReason::StopScanUnproven) => QuarantineReason::StopScanUnproven,
                Some(LifecycleReason::DeviceNotReprobed)
                | Some(LifecycleReason::DeviceGenerationNotNewer) => QuarantineReason::DeviceReset,
                Some(LifecycleReason::VtYieldUnproven) => QuarantineReason::VtYieldUnproven,
                Some(LifecycleReason::TrustedCoverageUnproven) => {
                    QuarantineReason::TrustedCoverageUnproven
                }
                _ => QuarantineReason::UnknownCommitOutcome,
            };
            for output in self.outputs.clone() {
                self.gate
                    .quarantine(output.output_id, output.output_generation, reason);
            }
        }
        let result = match step.reason {
            Some(LifecycleReason::TrustedCoverageUnproven)
            | Some(LifecycleReason::StopScanUnproven) => TraceResult::Quarantined,
            Some(LifecycleReason::AuthorityRemoved) => TraceResult::Sealed,
            Some(LifecycleReason::StaleGeneration) => TraceResult::Missing,
            Some(_) => TraceResult::Rejected,
            None => TraceResult::Ok,
        };
        let event = self
            .seat_event(TraceName::SeatState, result)
            .with_transition(step.state.label());
        let _ = self.emit(event);
        step
    }

    pub fn startup_checked(
        &mut self,
        outputs_proven: bool,
        operating_screen_available: bool,
    ) -> LifecycleStep {
        let step = self
            .lifecycle
            .device_authority_checked(outputs_proven, operating_screen_available);
        self.apply(step, RouteFacts::none())
    }

    pub fn auth_started(&mut self) -> LifecycleStep {
        let step = self.lifecycle.auth_started();
        self.apply(step, RouteFacts::none())
    }

    pub fn auth_succeeded(&mut self, login_generation: u64, domain: u64) -> LifecycleStep {
        let step = self.lifecycle.auth_succeeded(login_generation, domain);
        self.apply(step, RouteFacts::none())
    }

    pub fn abandon_authorization(&mut self) -> LifecycleStep {
        let step = self.lifecycle.abort_authorization();
        self.apply(step, RouteFacts::none())
    }

    /// Clear a withdrawn login's authorization without a state transition.
    pub fn withdraw_authorization(&mut self) {
        self.lifecycle.withdraw_authorization();
    }

    pub fn auth_failed(&mut self) -> LifecycleStep {
        let step = self.lifecycle.auth_failed();
        self.apply(step, RouteFacts::none())
    }

    /// Rotate the Greeter's form input challenge without entering
    /// `Authenticating` or modifying the authentication attempt generation.
    pub fn rotate_greeter_challenge(
        &mut self,
        expected_seat_generation: u32,
        expected_challenge: (u64, u32),
    ) -> LifecycleStep {
        let current =
            self.router.active_trusted_challenge(self.seat_id) == Some(expected_challenge);
        let step = self
            .lifecycle
            .rotate_greeter_challenge(expected_seat_generation, current);
        self.apply(step, RouteFacts::none())
    }

    pub fn auth_indeterminate(&mut self) -> LifecycleStep {
        let step = self.lifecycle.auth_indeterminate();
        self.apply(step, RouteFacts::none())
    }

    pub fn producer_activated(&mut self, login_still_valid: bool) -> LifecycleStep {
        let step = self.lifecycle.producer_activated(login_still_valid);
        self.apply(step, RouteFacts::none())
    }

    pub fn producer_lost(&mut self, login_still_valid: bool) -> LifecycleStep {
        let step = self.lifecycle.producer_lost(login_still_valid);
        self.apply(step, RouteFacts::none())
    }

    /// First frame. Only a confirmed hardware flip with matching current
    /// output/layout/authorization opens ordinary input.
    pub fn first_frame_presented(
        &mut self,
        proof: FirstFrameProof,
        facts: RouteFacts,
    ) -> LifecycleStep {
        let step = self.lifecycle.first_frame_presented(proof);
        self.apply(step, facts)
    }

    pub fn lock(&mut self, proof: TransitionProof) -> LifecycleStep {
        let step = self.lifecycle.lock(proof);
        self.apply(step, RouteFacts::none())
    }

    pub fn logout(&mut self, proof: TransitionProof) -> LifecycleStep {
        let step = self.lifecycle.logout(proof);
        self.apply(step, RouteFacts::none())
    }

    pub fn switch_user(&mut self, proof: TransitionProof) -> LifecycleStep {
        let step = self.lifecycle.switch_user(proof);
        self.apply(step, RouteFacts::none())
    }

    pub fn complete_retire(&mut self, proof: TransitionProof) -> LifecycleStep {
        let step = self.lifecycle.complete_retire(proof);
        self.apply(step, RouteFacts::none())
    }

    pub fn unlock_authenticated(&mut self, challenge_current: bool) -> LifecycleStep {
        let step = self.lifecycle.unlock_authenticated(challenge_current);
        self.apply(step, RouteFacts::none())
    }

    pub fn unlock_failed(&mut self) -> LifecycleStep {
        let step = self.lifecycle.unlock_failed();
        self.apply(step, RouteFacts::none())
    }

    pub fn preparation_timeout(&mut self, login_still_valid: bool) -> LifecycleStep {
        let step = self.lifecycle.preparation_timeout(login_still_valid);
        self.apply(step, RouteFacts::none())
    }

    pub fn vt_yield(&mut self, proof: TransitionProof) -> LifecycleStep {
        let step = self.lifecycle.vt_yield(proof);
        let applied = self.apply(step, RouteFacts::none());
        let event = self
            .seat_event(TraceName::VtYield, TraceResult::Ok)
            .with_transition(applied.state.label());
        let _ = self.emit(event);
        applied
    }

    pub fn vt_resume(&mut self, proof: DeviceResumeProof, target: ResumeTarget) -> LifecycleStep {
        let step = self.lifecycle.vt_resume(proof, target);
        let applied = self.apply(step, RouteFacts::none());
        let event = self
            .seat_event(TraceName::VtResume, TraceResult::Ok)
            .with_transition(applied.state.label());
        let _ = self.emit(event);
        applied
    }

    pub fn hotplug(&mut self, layout_generation: u32) -> LifecycleStep {
        let step = self.lifecycle.hotplug(layout_generation);
        let applied = self.apply(step, RouteFacts::none());
        let event = self
            .seat_event(TraceName::Hotplug, TraceResult::Ok)
            .with_transition(applied.state.label());
        let _ = self.emit(event);
        applied
    }

    pub fn suspend(&mut self) -> LifecycleStep {
        let step = self.lifecycle.suspend();
        let applied = self.apply(step, RouteFacts::none());
        let event = self
            .seat_event(TraceName::Suspend, TraceResult::Ok)
            .with_transition(applied.state.label());
        let _ = self.emit(event);
        applied
    }

    pub fn resume(&mut self, proof: DeviceResumeProof, target: ResumeTarget) -> LifecycleStep {
        let step = self.lifecycle.resume(proof, target);
        let applied = self.apply(step, RouteFacts::none());
        let event = self
            .seat_event(TraceName::Resume, TraceResult::Ok)
            .with_transition(applied.state.label());
        let _ = self.emit(event);
        applied
    }

    /// Adopt the device-resume generations without publishing the target
    /// state; the caller must prove the safe surface before calling
    /// `resume_finish`.
    pub fn resume_prepare(
        &mut self,
        proof: DeviceResumeProof,
        target: ResumeTarget,
    ) -> LifecycleStep {
        let step = self.lifecycle.vt_resume_prepare(proof, target);
        self.apply(step, RouteFacts::none())
    }

    pub fn resume_is_pending(&self, target: ResumeTarget, device_generation: u32) -> bool {
        self.lifecycle.resume_is_pending(target, device_generation)
    }

    pub fn resume_finish(&mut self, target: ResumeTarget, device_generation: u32) -> LifecycleStep {
        let step = self.lifecycle.vt_resume_finish(target, device_generation);
        let applied = self.apply(step, RouteFacts::none());
        let event = self
            .seat_event(TraceName::Resume, TraceResult::Ok)
            .with_transition(applied.state.label());
        let _ = self.emit(event);
        applied
    }

    pub fn gpu_reset(&mut self) -> LifecycleStep {
        let step = self.lifecycle.gpu_reset();
        let applied = self.apply(step, RouteFacts::none());
        let event = self
            .seat_event(TraceName::DeviceReset, TraceResult::Quarantined)
            .with_transition(applied.state.label());
        let _ = self.emit(event);
        applied
    }

    pub fn device_reset(&mut self) -> LifecycleStep {
        let step = self.lifecycle.device_reset();
        let applied = self.apply(step, RouteFacts::none());
        let event = self
            .seat_event(TraceName::DeviceReset, TraceResult::Quarantined)
            .with_transition(applied.state.label());
        let _ = self.emit(event);
        applied
    }

    pub fn worker_crashed(&mut self) -> LifecycleStep {
        let step = self.lifecycle.worker_crashed();
        let applied = self.apply(step, RouteFacts::none());
        let event = self
            .seat_event(TraceName::WorkerCrash, TraceResult::Rejected)
            .with_transition(applied.state.label());
        let _ = self.emit(event);
        applied
    }

    pub fn compiler_crashed(&mut self) -> LifecycleStep {
        let step = self.lifecycle.compiler_crashed();
        self.apply(step, RouteFacts::none())
    }

    pub fn compositor_disconnected(&mut self) -> LifecycleStep {
        let step = self.lifecycle.compositor_disconnected();
        let applied = self.apply(step, RouteFacts::none());
        let event = self
            .seat_event(TraceName::CompositorDisconnected, TraceResult::Sealed)
            .with_transition(applied.state.label());
        let _ = self.emit(event);
        applied
    }

    pub fn control_plane_lost(&mut self, safe_state_proven: bool) -> LifecycleStep {
        let step = self.lifecycle.control_plane_lost(safe_state_proven);
        let applied = self.apply(step, RouteFacts::none());
        let event = self
            .seat_event(TraceName::ControlPlaneLost, TraceResult::Sealed)
            .with_transition(applied.state.label());
        let _ = self.emit(event);
        applied
    }

    pub fn control_plane_restored(&mut self) -> LifecycleStep {
        let step = self.lifecycle.control_plane_restored();
        let applied = self.apply(step, RouteFacts::none());
        let event = self
            .seat_event(TraceName::ControlPlaneRestored, TraceResult::Ok)
            .with_transition(applied.state.label());
        let _ = self.emit(event);
        applied
    }

    pub fn recover_from_quarantine(&mut self, proof: AuthorityRecoveryProof) -> LifecycleStep {
        let step = self.lifecycle.recover_from_quarantine(proof);
        self.apply(step, RouteFacts::none())
    }

    pub fn quarantine(&mut self) -> LifecycleStep {
        let step = self.lifecycle.quarantine();
        self.apply(step, RouteFacts::none())
    }

    /// Accept device-authority removal: seal ordinary input, clear the old
    /// challenge and record the removal in the diagnostic trace.
    pub fn accept_removal(&mut self) -> LifecycleStep {
        let step = self.lifecycle.accept_removal();
        let applied = self.apply(step, RouteFacts::none());
        if applied.seal_normal_input && applied.reason == Some(LifecycleReason::AuthorityRemoved) {
            let event = self
                .seat_event(TraceName::SeatRemoved, TraceResult::Sealed)
                .with_transition(applied.state.label());
            let _ = self.emit(event);
        }
        applied
    }

    /// The removal safety budget expired without a safe replacement or
    /// stop-scan proof: quarantine the affected resources.
    pub fn removal_timeout(&mut self) -> LifecycleStep {
        let step = self.lifecycle.removal_timeout();
        let applied = self.apply(step, RouteFacts::none());
        if applied.changed() {
            let event = self
                .seat_event(TraceName::SeatRemoved, TraceResult::Quarantined)
                .with_transition(applied.state.label());
            let _ = self.emit(event);
        }
        applied
    }

    /// Every removal obligation is met: runtime resources may be recycled
    /// while the old accounting stays inoperable.
    pub fn mark_removal_reclaimed(&mut self) -> LifecycleStep {
        let step = self.lifecycle.mark_removal_reclaimed();
        let applied = self.apply(step, RouteFacts::none());
        if applied.changed() {
            let event = self
                .seat_event(TraceName::SeatRemoved, TraceResult::Ok)
                .with_transition(applied.state.label());
            let _ = self.emit(event);
        }
        applied
    }

    pub fn reissue_generation(&mut self, previous_generation: u32) -> bool {
        self.lifecycle.reissue_generation(previous_generation)
    }

    pub fn force_seal(&mut self) {
        self.router.seal_all(self.seat_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::{InputKind, InputTrust, RouteTarget};
    use crate::trusted_ui::TrustedLayerKind;

    fn seat() -> SystemSeat {
        SystemSeat::new(
            1,
            vec![
                OutputHandle {
                    output_id: 1,
                    output_generation: 1,
                },
                OutputHandle {
                    output_id: 2,
                    output_generation: 1,
                },
            ],
        )
    }

    fn facts() -> RouteFacts {
        RouteFacts {
            domain: 7,
            producer_id: 9,
            authorization_generation: 1,
        }
    }

    fn input(route_generation: u32, trust: InputTrust) -> InputEvent {
        InputEvent {
            device_id: 10,
            device_generation: 1,
            seat_id: 1,
            seat_generation: 1,
            route_generation,
            authorization_generation: 1,
            trust,
            kind: InputKind::Keyboard,
            challenge_id: Some(1),
            challenge_generation: Some(1),
        }
    }

    fn desktop(seat: &mut SystemSeat) {
        seat.bind_device(10, 1);
        seat.startup_checked(true, true);
        seat.auth_started();
        seat.auth_succeeded(1, 7);
        seat.producer_activated(true);
        let step = seat.first_frame_presented(
            FirstFrameProof::current(true, true, true, true, true),
            facts(),
        );
        assert_eq!(step.state, SeatState::Desktop);
    }

    fn trusted_event_for(seat: &SystemSeat, challenge_generation: u32) -> InputEvent {
        InputEvent {
            device_id: 10,
            device_generation: 1,
            seat_id: 1,
            seat_generation: seat.lifecycle().seat_generation(),
            route_generation: seat.route_generation(),
            authorization_generation: 1,
            trust: InputTrust::Trusted,
            kind: InputKind::Keyboard,
            challenge_id: Some(u64::from(challenge_generation)),
            challenge_generation: Some(challenge_generation),
        }
    }

    fn assert_trusted_routes(seat: &mut SystemSeat, challenge_generation: u32) {
        let event = trusted_event_for(seat, challenge_generation);
        let decision = seat.route_input(&event);
        assert!(
            matches!(
                decision,
                RouteDecision::Routed(RouteTarget::TrustedChallenge { .. })
            ),
            "expected current challenge {challenge_generation} to route, got {decision:?}"
        );
    }

    fn assert_no_trusted_challenge(seat: &mut SystemSeat, challenge_generation: u32) {
        let event = trusted_event_for(seat, challenge_generation);
        let decision = seat.route_input(&event);
        assert!(
            matches!(
                decision,
                RouteDecision::Dropped(DropReason::NoTrustedChallenge)
            ),
            "expected no trusted challenge, got {decision:?}"
        );
    }

    fn greeter_with_challenge() -> SystemSeat {
        let mut seat = seat();
        seat.bind_device(10, 1);
        seat.startup_checked(true, true);
        assert_eq!(seat.state(), SeatState::Greeter);
        let challenge_generation = seat.lifecycle().challenge_generation();
        assert_trusted_routes(&mut seat, challenge_generation);
        seat
    }

    fn locked_with_challenge() -> SystemSeat {
        let mut seat = seat();
        desktop(&mut seat);
        seat.lock(TransitionProof::complete(true, true));
        assert_eq!(seat.state(), SeatState::Locked);
        let challenge_generation = seat.lifecycle().challenge_generation();
        assert_trusted_routes(&mut seat, challenge_generation);
        seat
    }

    #[test]
    fn lifecycle_seals_input_and_quarantines_outputs_on_unproven_lock() {
        let mut seat = seat();
        desktop(&mut seat);
        let route = seat.route_generation();
        let event = input(route, InputTrust::Ordinary);
        match seat.route_input(&event) {
            RouteDecision::Routed(RouteTarget::DomainProducer {
                domain,
                producer_id,
                ..
            }) => {
                assert_eq!(domain, 7);
                assert_eq!(producer_id, 9);
            }
            other => panic!("expected producer route, got {other:?}"),
        }

        let step = seat.lock(TransitionProof::complete(true, false));
        assert_eq!(step.state, SeatState::Retiring);
        assert!(seat.is_output_quarantined(1, 1));
        assert!(seat.is_output_quarantined(2, 1));
        assert!(matches!(
            seat.route_input(&event),
            RouteDecision::Dropped(DropReason::StaleRouteGeneration)
        ));
        // The lock is not reported complete without stop-scan proof.
        assert_eq!(seat.state(), SeatState::Retiring);

        // Re-probing the output into a new generation clears its isolation.
        assert!(seat.reprobe_output(1, 2));
        assert!(!seat.is_output_quarantined(1, 2));
        assert!(seat.is_output_quarantined(2, 1));
        assert!(!seat.reprobe_output(1, 2));
        assert!(!seat.reprobe_output(9, 3));
        assert_eq!(seat.output_handle(1).expect("handle").output_generation, 2);
        assert!(seat.output_handle(9).is_none());
    }

    #[test]
    fn trusted_ui_coverage_and_end_point_gate_are_enforced_together() {
        let mut seat = seat();
        let layer = seat
            .show_trusted_layer(
                1,
                1,
                TrustedLayerSpec::opaque_full(TrustedLayerKind::SafetyBase, 1),
            )
            .expect("safety base");
        assert!(!seat.trusted_coverage_proven(1, 1));
        assert!(!seat.confirm_trusted_displayed(1, 1, &[]));
        assert!(seat.confirm_trusted_displayed(1, 1, &[layer.layer_id]));
        assert!(seat.trusted_coverage_proven(1, 1));
        assert_eq!(seat.trusted_layers(1).len(), 1);
        assert!(seat.trusted_requirement(1).present);

        // Direct scanout is refused while trusted UI is visible.
        assert!(seat
            .admit_frame(1, 1, PresentationPath::DirectScanout, 1)
            .is_err());
        seat.quarantine_output(1, 1, QuarantineReason::TrustedCoverageUnproven);
        assert_eq!(
            seat.quarantine_reason(1, 1),
            Some(QuarantineReason::TrustedCoverageUnproven)
        );
        assert!(seat
            .admit_frame(1, 1, PresentationPath::FullSystemComposition, 1)
            .is_err());
        assert!(seat.hide_trusted_layer(1, layer.layer_id).is_some());
        assert!(!seat.trusted_coverage_proven(1, 1));
        assert_eq!(seat.lifecycle().state(), SeatState::Checking);
        assert!(seat.trace().events().len() >= 3);
        assert!(!seat.trace_json().is_empty());
        assert!(seat
            .trace()
            .events()
            .iter()
            .all(|event| event.event_schema_version == crate::diagnostic::EVENT_SCHEMA_VERSION));
    }

    #[test]
    fn lifecycle_transitions_clear_stale_trusted_challenges() {
        let mut yielded = greeter_with_challenge();
        let challenge = yielded.lifecycle().challenge_generation();
        yielded.vt_yield(TransitionProof::complete(true, true));
        assert_eq!(yielded.state(), SeatState::Paused);
        assert_no_trusted_challenge(&mut yielded, challenge);

        let mut suspended = greeter_with_challenge();
        let challenge = suspended.lifecycle().challenge_generation();
        suspended.suspend();
        assert_eq!(suspended.state(), SeatState::Paused);
        assert_no_trusted_challenge(&mut suspended, challenge);

        let mut reset = greeter_with_challenge();
        let challenge = reset.lifecycle().challenge_generation();
        reset.device_reset();
        assert_eq!(reset.state(), SeatState::Quarantined);
        assert_no_trusted_challenge(&mut reset, challenge);

        // A new challenge is bound on resume; the old one cannot be reused and
        // entering Desktop still drops the current challenge.
        let mut resumed = greeter_with_challenge();
        let old_challenge = resumed.lifecycle().challenge_generation();
        resumed.vt_yield(TransitionProof::complete(true, true));
        let recovered = resumed.vt_resume(
            DeviceResumeProof {
                device_reprobed: true,
                new_device_generation: 2,
            },
            ResumeTarget::Greeter,
        );
        assert_eq!(recovered.state, SeatState::Greeter);
        assert_no_trusted_challenge(&mut resumed, old_challenge);
        let new_challenge = resumed.lifecycle().challenge_generation();
        assert_trusted_routes(&mut resumed, new_challenge);
        desktop(&mut resumed);
        assert_eq!(resumed.state(), SeatState::Desktop);
        assert_no_trusted_challenge(&mut resumed, new_challenge);
    }

    #[test]
    fn authentication_and_unlock_transitions_clear_trusted_challenges() {
        let mut succeeded = greeter_with_challenge();
        succeeded.auth_started();
        let challenge = succeeded.lifecycle().challenge_generation();
        assert_trusted_routes(&mut succeeded, challenge);
        succeeded.auth_succeeded(1, 7);
        assert_eq!(succeeded.state(), SeatState::Preparing);
        assert_no_trusted_challenge(&mut succeeded, challenge);

        let mut indeterminate = greeter_with_challenge();
        indeterminate.auth_started();
        let challenge = indeterminate.lifecycle().challenge_generation();
        assert_trusted_routes(&mut indeterminate, challenge);
        indeterminate.auth_indeterminate();
        assert_eq!(indeterminate.state(), SeatState::Recovering);
        assert_no_trusted_challenge(&mut indeterminate, challenge);

        let mut failed = greeter_with_challenge();
        failed.auth_started();
        let old_challenge = failed.lifecycle().challenge_generation();
        assert_trusted_routes(&mut failed, old_challenge);
        failed.auth_failed();
        assert_eq!(failed.state(), SeatState::Greeter);
        assert_no_trusted_challenge(&mut failed, old_challenge);
        let new_challenge = failed.lifecycle().challenge_generation();
        assert_trusted_routes(&mut failed, new_challenge);

        let mut unlocked = locked_with_challenge();
        let challenge = unlocked.lifecycle().challenge_generation();
        unlocked.unlock_authenticated(true);
        assert_eq!(unlocked.state(), SeatState::Preparing);
        assert_no_trusted_challenge(&mut unlocked, challenge);

        let mut rejected = locked_with_challenge();
        let challenge = rejected.lifecycle().challenge_generation();
        let step = rejected.unlock_authenticated(false);
        assert_eq!(step.state, SeatState::Locked);
        assert_no_trusted_challenge(&mut rejected, challenge);
    }

    #[test]
    fn hotplug_and_locked_retire_clear_trusted_challenges() {
        let mut greeter = greeter_with_challenge();
        let challenge = greeter.lifecycle().challenge_generation();
        greeter.hotplug(2);
        assert_eq!(greeter.state(), SeatState::Greeter);
        assert_no_trusted_challenge(&mut greeter, challenge);

        let mut authenticating = greeter_with_challenge();
        authenticating.auth_started();
        let challenge = authenticating.lifecycle().challenge_generation();
        assert_trusted_routes(&mut authenticating, challenge);
        authenticating.hotplug(2);
        assert_eq!(authenticating.state(), SeatState::Authenticating);
        assert_no_trusted_challenge(&mut authenticating, challenge);

        let mut locked = locked_with_challenge();
        let challenge = locked.lifecycle().challenge_generation();
        locked.hotplug(2);
        assert_eq!(locked.state(), SeatState::Locked);
        assert_no_trusted_challenge(&mut locked, challenge);

        let mut logout = locked_with_challenge();
        let challenge = logout.lifecycle().challenge_generation();
        let step = logout.logout(TransitionProof::complete(true, false));
        assert_eq!(step.state, SeatState::Retiring);
        assert_no_trusted_challenge(&mut logout, challenge);

        let mut switch = locked_with_challenge();
        let challenge = switch.lifecycle().challenge_generation();
        let step = switch.switch_user(TransitionProof::complete(false, true));
        assert_eq!(step.state, SeatState::Retiring);
        assert_no_trusted_challenge(&mut switch, challenge);
    }

    #[test]
    fn every_lifecycle_and_trusted_ui_operation_has_a_seat_entry_point() {
        let mut first = seat();
        // Startup without an operating screen stays checking; with one it
        // reaches greeter.
        assert_eq!(
            first.startup_checked(true, false).state,
            SeatState::Checking
        );
        assert_eq!(first.startup_checked(true, true).state, SeatState::Greeter);
        assert_eq!(first.auth_started().state, SeatState::Authenticating);
        assert_eq!(first.auth_failed().state, SeatState::Greeter);
        first.auth_started();
        assert_eq!(first.auth_indeterminate().state, SeatState::Recovering);
        assert_eq!(first.producer_activated(false).state, SeatState::Greeter);

        // Complete desktop then walk retirement with and without proof.
        first.auth_started();
        first.auth_succeeded(1, 7);
        first.producer_activated(true);
        first.first_frame_presented(
            FirstFrameProof::current(true, true, true, true, true),
            facts(),
        );
        assert_eq!(
            first
                .switch_user(TransitionProof::complete(true, false))
                .state,
            SeatState::Retiring
        );
        assert_eq!(
            first
                .complete_retire(TransitionProof::complete(true, true))
                .state,
            SeatState::Locked
        );
        assert_eq!(first.unlock_authenticated(true).state, SeatState::Preparing);
        assert_eq!(first.preparation_timeout(true).state, SeatState::Recovering);
        assert_eq!(first.producer_lost(false).state, SeatState::Greeter);
        assert_eq!(first.hotplug(2).state, SeatState::Greeter);
        assert_eq!(first.suspend().state, SeatState::Paused);
        assert_eq!(
            first
                .resume(
                    DeviceResumeProof {
                        device_reprobed: false,
                        new_device_generation: 9,
                    },
                    ResumeTarget::Recovering
                )
                .state,
            SeatState::Quarantined
        );
        assert_eq!(
            first
                .recover_from_quarantine(AuthorityRecoveryProof {
                    device_verified: true,
                    login_verified: true,
                    presentation_verified: true,
                })
                .state,
            SeatState::Checking
        );
        assert_eq!(first.quarantine().state, SeatState::Quarantined);
        assert_eq!(first.control_plane_restored().state, SeatState::Checking);
        assert_eq!(first.control_plane_lost(true).state, SeatState::Paused);
        assert_eq!(
            first.control_plane_lost(false).state,
            SeatState::Quarantined
        );

        // Worker/compiler crashes and device resets do not invent a new seat
        // state; device loss quarantines and isolates.
        let mut second = seat();
        desktop(&mut second);
        assert_eq!(second.worker_crashed().state, SeatState::Desktop);
        assert_eq!(second.compiler_crashed().state, SeatState::Desktop);
        assert_eq!(second.device_reset().state, SeatState::Quarantined);
        second.force_seal();
        assert!(second.is_normal_input_sealed());
        assert!(second
            .trace()
            .events()
            .iter()
            .any(|event| event.event_name == TraceName::SeatState));
        assert!(second.output_handle(2).is_some());
        assert!(second.trusted_layers(2).is_empty());
        assert!(!second.is_output_quarantined(1, 99));
        assert!(second.quarantine_reason(1, 1).is_some());
    }

    #[test]
    fn recovery_events_keep_state_ownership_and_seal_input() {
        let mut seat = seat();
        desktop(&mut seat);
        let worker_generation = seat.lifecycle().worker_generation();
        let step = seat.worker_crashed();
        assert_eq!(step.state, SeatState::Desktop);
        assert_eq!(seat.lifecycle().worker_generation(), worker_generation + 1);

        let step = seat.compositor_disconnected();
        assert_eq!(step.state, SeatState::Recovering);
        assert!(seat.is_normal_input_sealed());
        let step = seat.producer_activated(true);
        assert_eq!(step.state, SeatState::Preparing);
        let step = seat.first_frame_presented(
            FirstFrameProof::current(true, true, true, true, true),
            facts(),
        );
        assert_eq!(step.state, SeatState::Desktop);

        let step = seat.vt_yield(TransitionProof::complete(true, true));
        assert_eq!(step.state, SeatState::Paused);
        let step = seat.vt_resume(
            DeviceResumeProof {
                device_reprobed: true,
                new_device_generation: 2,
            },
            ResumeTarget::Greeter,
        );
        assert_eq!(step.state, SeatState::Greeter);
        assert!(seat.is_normal_input_sealed());
        assert!(seat
            .trace()
            .events()
            .iter()
            .any(|event| event.event_name == TraceName::VtResume));
        assert!(seat
            .trace()
            .events()
            .iter()
            .any(|event| event.event_name == TraceName::CompositorDisconnected));
        assert_eq!(seat.device_generation(), 2);

        // Authorization revocation seals input without claiming lock/logout.
        seat.seal_input();
        assert!(seat.is_normal_input_sealed());
        assert_eq!(seat.state(), SeatState::Greeter);
    }
}

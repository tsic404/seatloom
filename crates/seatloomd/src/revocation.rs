//! Per-Seat revocation authority and shared lifecycle ledger.
//!
//! One authority is created by the Seat/service composition root and shared by
//! every display-manager generation, the Starter worker and the effect
//! committer for that Seat. Dropping a display manager detaches its ownership
//! but never clears the ledger, so an in-process replacement can adopt the
//! previous generation's attempts and observe the original worker's close
//! completion before it publishes a fillable form.
//!
//! The deadline execution context only reads its monotonic clock and mutates
//! this ledger. It never takes the Engine, job, effect, backend, probe or form
//! locks and never calls PAM, a config readback, a probe or a display commit.

use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[cfg(test)]
use seatloom_core::greeter::GreeterLayout;
use seatloom_core::greeter::{
    AccountCandidate, GreeterAction, GreeterFocus, GreeterFrame, GreeterPhase, GreeterView,
    NetworkState,
};
#[cfg(test)]
use seatloom_core::greeter::{GreeterNotice, GreeterStep, GreeterSubmission};
use seatloom_core::render::OwnedSurface;
use seatloom_core::{
    AuthPurpose, AuthRequest, AuthorityBinding, Engine, GreeterChallenge, GreeterPurpose,
    ResumeTarget, SeatState,
};

use crate::cleanup::SessionLeaseObserver;
use crate::display_manager::SubmissionConfig;
use crate::effect::{
    gens_locked, AuthResultBinding, JobRegistry, PamJob, PublicationGate, SeatBinding,
    SubmitAuthBinding,
};

type MonoClock = Arc<dyn Fn() -> Instant + Send + Sync>;

/// Opaque per-attempt handle. Fields are private so callers can only present a
/// handle produced by the authority itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AttemptHandle {
    id: u64,
    nonce: u64,
}

/// Opaque handle to the authority's one mutable form/credential record for a
/// Seat. A fresh handle is issued every time a fillable form is opened or
/// reopened; an old handle can never reopen or address the form record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FormHandle {
    id: u64,
    #[allow(dead_code)]
    nonce: u64,
}

/// One-way attempt lifecycle. `Active -> Starting` is the only PAM entry
/// permission; `Revoked` is absorbing and a deadline can never be extended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AttemptState {
    Active,
    Starting,
    Revoked,
    Settling,
    Settled,
}

/// Terminal disposition recorded before visible form cleanup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Disposition {
    Expired,
    Cancelled,
    Rejected,
    Stale,
    Denied,
    Unavailable,
    Suppress,
}

/// Input snapshot for one manual submission at the instant it was submitted.
pub(crate) struct AttemptSpec {
    pub seat_generation: Option<u32>,
    pub view_generation: u64,
    pub purpose: GreeterPurpose,
    pub form_challenge: GreeterChallenge,
    pub form_attempt_id: u64,
    pub form_handle: FormHandle,
    pub submitted_at: Instant,
    pub initial_timeout: Duration,
    pub initial_config: SubmissionConfig,
}

/// Outcome of the single linearized begin-authentication transaction. It is
/// the only place that issues a new login challenge, consumes the frozen
/// submission and queues its PAM job.
pub(crate) enum BeginAuthTransaction {
    Started { job: PamJob },
    Expired,
    Stale,
}

/// Full binding supplied by the Starter worker at the PAM entry gate.
#[derive(Clone, Debug)]
pub(crate) struct PamBinding {
    pub deadline: Instant,
    pub seat: SeatBinding,
    pub view_generation: u64,
    pub purpose: GreeterPurpose,
    pub form_challenge: GreeterChallenge,
    pub attempt_id: u64,
    pub account: String,
    pub config: SubmissionConfig,
    pub authority_binding: Option<AuthorityBinding>,
}

/// Snapshot of an attempt as seen by the display manager or a replacement.
#[derive(Clone, Debug)]
pub(crate) struct AttemptSnapshot {
    pub handle: AttemptHandle,
    pub disposition: Option<Disposition>,
    pub deadline: Instant,
    pub seat_generation: Option<u32>,
    pub accepted: bool,
    pub config: Option<SubmissionConfig>,
    pub authority_binding: Option<AuthorityBinding>,
    pub purpose: GreeterPurpose,
    pub binding: Option<AuthResultBinding>,
    pub worker_active: bool,
    pub withdraw_job: Option<u64>,
    pub revoke: Option<AuthResultBinding>,
}

struct AttemptRecord {
    handle: AttemptHandle,
    seat_id: u64,
    owner_token: u64,
    owner_present: bool,
    state: AttemptState,
    disposition: Option<Disposition>,
    submitted_at: Instant,
    deadline: Instant,
    view_generation: u64,
    purpose: GreeterPurpose,
    form_challenge: GreeterChallenge,
    form_attempt_id: u64,
    form_handle: FormHandle,
    seat_generation: Option<u32>,
    config: Option<SubmissionConfig>,
    authority_binding: Option<AuthorityBinding>,
    accepted: bool,
    request: Option<AuthRequest>,
    binding: Option<AuthResultBinding>,
    worker_active: bool,
    withdraw_job: Option<u64>,
    revoke: Option<AuthResultBinding>,
    leases: Vec<u64>,
}

impl AttemptRecord {
    fn snapshot(&self) -> AttemptSnapshot {
        AttemptSnapshot {
            handle: self.handle,
            disposition: self.disposition,
            deadline: self.deadline,
            seat_generation: self.seat_generation,
            accepted: self.accepted,
            config: self.config.clone(),
            authority_binding: self.authority_binding.clone(),
            purpose: self.purpose,
            binding: self.binding,
            worker_active: self.worker_active,
            withdraw_job: self.withdraw_job,
            revoke: self.revoke,
        }
    }

    fn live(&self) -> bool {
        matches!(self.state, AttemptState::Active | AttemptState::Starting)
    }

    /// Drop the revocable account/secret storage. Once an attempt is revoked
    /// no entry point may read these values back, even before the display
    /// manager clears its visible form.
    fn clear_sensitive(&mut self) {
        self.request = None;
    }

    fn revoke_locked(&mut self, disposition: Disposition) {
        self.state = AttemptState::Revoked;
        self.disposition.get_or_insert(disposition);
        self.clear_sensitive();
    }
}

/// Credential version bound by one active submission. The secret itself stays
/// in the authority's single `GreeterView`; writes are refused while this
/// binding exists, and the submission consumes the frozen account and secret
/// exactly once.
#[derive(Clone)]
struct FrozenSubmission {
    attempt: AttemptHandle,
    deadline: Instant,
    credential_version: u64,
    account: String,
    consumed: bool,
}

struct TransactionSnapshot {
    live: bool,
    disposition: Option<Disposition>,
    accepted: bool,
    state: AttemptState,
    seat_id: u64,
    seat_generation: Option<u32>,
    view_generation: u64,
    purpose: GreeterPurpose,
    form_challenge: GreeterChallenge,
    form_attempt_id: u64,
    deadline: Instant,
    config: Option<SubmissionConfig>,
    form_handle: FormHandle,
}

/// The single mutable form/credential record for a Seat, owned by the
/// authority's ledger. Every read, edit, input, challenge check, submission
/// and PAM secret claim addresses it through the same linearized operation.
struct FormRecord {
    handle: FormHandle,
    owner_token: Option<u64>,
    view_generation: u64,
    seat_generation: Option<u32>,
    view: GreeterView,
    attempt: Option<AttemptHandle>,
    deadline: Option<Instant>,
    closed: bool,
    credential_version: u64,
    frozen: Option<FrozenSubmission>,
    candidate: u64,
    delivered_outputs: std::collections::HashSet<u64>,
    route: Option<FormRoute>,
    pending_recovery: Option<PendingFormRecovery>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FormRoute {
    seat_generation: u32,
    challenge: GreeterChallenge,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PendingRecoveryKind {
    LoginUnavailable,
    Cancelled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingFormRecovery {
    handle: FormHandle,
    view_generation: u64,
    seat_generation: u32,
    challenge: GreeterChallenge,
    attempt: Option<AttemptHandle>,
    kind: PendingRecoveryKind,
}

/// Non-secret presentation settings carried from a sealed Greeter login view
/// into the clean recovery target and the installed replacement form. It
/// never includes the account, secret, category selection or challenge.
struct RecoverySnapshot {
    rescue_available: bool,
    osk_available: bool,
    network: NetworkState,
    candidates: Vec<AccountCandidate>,
}

impl RecoverySnapshot {
    fn from_view(view: &GreeterView) -> Self {
        RecoverySnapshot {
            rescue_available: view.rescue_available(),
            osk_available: view.osk_available(),
            network: view.network_state(),
            candidates: view.account_candidates().to_vec(),
        }
    }

    fn into_view(self, kind: PendingRecoveryKind) -> GreeterView {
        let mut view = GreeterView::new(self.rescue_available, self.osk_available);
        view.set_purpose(GreeterPurpose::Login);
        view.set_account_candidates(self.candidates);
        view.set_network_state(self.network);
        match kind {
            PendingRecoveryKind::LoginUnavailable => view.show_login_unavailable(),
            PendingRecoveryKind::Cancelled => {
                if !view.cancel() {
                    view.set_ready();
                }
            }
        }
        view
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FormClose {
    Unavailable,
    Cancelled,
    Denied,
}

fn close_presentation(disposition: Disposition) -> FormClose {
    match disposition {
        Disposition::Cancelled => FormClose::Cancelled,
        Disposition::Denied => FormClose::Denied,
        _ => FormClose::Unavailable,
    }
}

fn recovery_kind(disposition: Disposition) -> Option<PendingRecoveryKind> {
    match disposition {
        Disposition::Suppress => None,
        Disposition::Cancelled => Some(PendingRecoveryKind::Cancelled),
        _ => Some(PendingRecoveryKind::LoginUnavailable),
    }
}

impl FormRecord {
    fn pending_recovery_candidate(
        &self,
        kind: PendingRecoveryKind,
        attempt: Option<AttemptHandle>,
        current_view_generation: u64,
    ) -> Option<PendingFormRecovery> {
        if self.closed
            || self.pending_recovery.is_some()
            || self.view_generation != current_view_generation
            || self.view.purpose() != GreeterPurpose::Login
            || self.attempt != attempt
        {
            return None;
        }
        let route = self.route?;
        if self.view.challenge() != Some(route.challenge)
            || self.frozen.as_ref().is_some_and(|frozen| frozen.consumed)
        {
            return None;
        }
        Some(PendingFormRecovery {
            handle: self.handle,
            view_generation: self.view_generation,
            seat_generation: route.seat_generation,
            challenge: route.challenge,
            attempt: self.attempt,
            kind,
        })
    }

    /// Seal this form generation in one operation: clear the visible fields
    /// and secret, remove the challenge and publication eligibility, drop the
    /// frozen submission and detach the attempt. The caller decides whether
    /// the terminal presentation is unavailable, cancelled or failed.
    fn close(&mut self, presentation: FormClose) {
        match presentation {
            FormClose::Unavailable => self.view.set_unavailable(),
            FormClose::Cancelled => {
                if !self.view.cancel() {
                    self.view.set_unavailable();
                }
            }
            FormClose::Denied => {
                let attempt_id = self.view.attempt_id();
                if !self.view.complete_denied(attempt_id) {
                    self.view.set_unavailable();
                }
            }
        }
        self.view.set_challenge(None);
        self.closed = true;
        self.deadline = None;
        self.attempt = None;
        self.seat_generation = None;
        self.frozen = None;
        self.invalidate_candidates();
    }

    /// Advance the frame candidate and clear the per-output delivery slots so
    /// an extracted frame can no longer be admitted after any state change.
    fn invalidate_candidates(&mut self) {
        self.candidate = self.candidate.wrapping_add(1);
        self.delivered_outputs.clear();
    }

    fn extracted(&self, fillable: bool) -> ExtractedFrame {
        ExtractedFrame {
            frame: self.view.frame(),
            binding: FrameBinding {
                handle: self.handle,
                attempt: self.attempt,
                view_generation: self.view_generation,
                seat_generation: self.seat_generation,
                deadline: self.deadline,
                candidate: self.candidate,
            },
            fillable,
        }
    }
}

/// Outcome of the single form-access gate. `Open` means the handle still
/// addresses the live form; `Closed` means it addresses the current form
/// record after it was revoked (the view is already cleared); `NotCurrent`
/// means the handle was superseded and can never address the form again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FormAccess {
    Open,
    Closed,
    NotCurrent,
}

/// Presentation binding carried with one extracted frame. A frame may only be
/// published as a still-fillable form while this binding remains the current
/// open form record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FrameBinding {
    handle: FormHandle,
    attempt: Option<AttemptHandle>,
    view_generation: u64,
    seat_generation: Option<u32>,
    deadline: Option<Instant>,
    candidate: u64,
}

/// Bounded drawing data extracted under the authority lock. The pixel
/// allocation and rasterization happen after the lock is released.
pub(crate) struct ExtractedFrame {
    frame: GreeterFrame,
    binding: FrameBinding,
    fillable: bool,
}

impl ExtractedFrame {
    pub(crate) fn denied(handle: FormHandle) -> Self {
        let mut view = GreeterView::new(false, false);
        view.set_unavailable();
        ExtractedFrame {
            frame: view.frame(),
            binding: FrameBinding {
                handle,
                attempt: None,
                view_generation: 0,
                seat_generation: None,
                deadline: None,
                candidate: 0,
            },
            fillable: false,
        }
    }

    pub(crate) fn binding(&self) -> &FrameBinding {
        &self.binding
    }

    pub(crate) fn is_fillable(&self) -> bool {
        self.fillable
    }

    pub(crate) fn render(&self, width: u32, height: u32) -> OwnedSurface {
        self.frame.render(width, height)
    }
}

/// Presentation binding for the clean Greeter target presented before a
/// pending resume is consumed. It carries the current owner, the sealed
/// pending intent, the accepted device ticket and the operating output
/// generation so a target rendered earlier can never be admitted later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ResumeTargetBinding {
    owner_token: u64,
    handle: FormHandle,
    view_generation: u64,
    seat_generation: u32,
    challenge: GreeterChallenge,
    attempt: Option<AttemptHandle>,
    kind: PendingRecoveryKind,
    device_generation: u32,
    output_id: u64,
    output_generation: u32,
    candidate: u64,
}

/// Bounded drawing data for one pending-resume target frame. It is rendered
/// after the ledger lock is released and admitted at the backend commit
/// point; it is never a fillable form and never carries credentials.
pub(crate) struct ResumeTargetCandidate {
    frame: GreeterFrame,
    binding: ResumeTargetBinding,
}

impl ResumeTargetCandidate {
    pub(crate) fn binding(&self) -> ResumeTargetBinding {
        self.binding
    }

    pub(crate) fn output_id(&self) -> u64 {
        self.binding.output_id
    }

    pub(crate) fn output_generation(&self) -> u32 {
        self.binding.output_generation
    }

    pub(crate) fn render(&self, width: u32, height: u32) -> OwnedSurface {
        self.frame.render(width, height)
    }
}

/// Opaque, authority-backed handle to the current form. It holds no account,
/// secret, challenge or editable state of its own: every method linearizes
/// through the authority's form-access operation, which re-checks the view
/// and seat generations and the monotonic deadline before reading or editing.
#[derive(Clone)]
pub struct FormView {
    authority: Arc<RevocationAuthority>,
    handle: FormHandle,
}

impl FormView {
    pub(crate) fn new(authority: Arc<RevocationAuthority>, handle: FormHandle) -> Self {
        FormView { authority, handle }
    }

    pub(crate) fn handle(&self) -> FormHandle {
        self.handle
    }

    /// Enter a new fillable form generation. This is called only when a form
    /// is opened or reopened, so a fillable form always has a fresh handle and
    /// an old handle can no longer address it. A superseded handle is refused
    /// without taking or re-keying the current record.
    pub(crate) fn reopen(&mut self, except: Option<AttemptHandle>) -> bool {
        match self.authority.form_reopen(self.handle, except) {
            Some(next) => {
                self.handle = next;
                true
            }
            None => false,
        }
    }

    fn read<R>(&self, op: impl FnOnce(&GreeterView) -> R, fallback: R) -> R {
        self.authority
            .form_read(self.handle, |form| op(&form.view))
            .unwrap_or(fallback)
    }

    fn write<R>(&mut self, op: impl FnOnce(&mut GreeterView) -> R, fallback: R) -> R {
        self.authority
            .form_write(self.handle, |form| op(&mut form.view))
            .unwrap_or(fallback)
    }

    /// Credential-editing operations are refused while an accepted submission
    /// has frozen this form's account and secret version.
    fn edit<R>(&mut self, op: impl FnOnce(&mut GreeterView) -> R, fallback: R) -> R {
        self.authority
            .form_edit(self.handle, |form| op(&mut form.view))
            .unwrap_or(fallback)
    }

    pub(crate) fn phase(&self) -> GreeterPhase {
        self.read(|view| view.phase(), GreeterPhase::Unavailable)
    }

    pub(crate) fn purpose(&self) -> GreeterPurpose {
        self.read(|view| view.purpose(), GreeterPurpose::Login)
    }

    pub fn account(&self) -> String {
        self.read(|view| view.account().to_string(), String::new())
    }

    pub fn secret_len(&self) -> usize {
        self.read(|view| view.secret_len(), 0)
    }

    #[cfg(test)]
    pub(crate) fn notice(&self) -> GreeterNotice {
        self.read(|view| view.notice(), GreeterNotice::None)
    }

    #[cfg(test)]
    pub(crate) fn step(&self) -> GreeterStep {
        self.read(|view| view.step(), GreeterStep::Account)
    }

    #[cfg(test)]
    pub(crate) fn focus(&self) -> GreeterFocus {
        self.read(|view| view.focus(), GreeterFocus::Account)
    }

    #[cfg(test)]
    pub(crate) fn status_label(&self) -> &'static str {
        self.read(|view| view.status_label(), "LOGIN UNAVAILABLE")
    }

    pub(crate) fn attempt_id(&self) -> u64 {
        self.read(|view| view.attempt_id(), 0)
    }

    pub fn challenge(&self) -> Option<GreeterChallenge> {
        self.read(|view| view.challenge(), None)
    }

    pub fn can_submit(&self) -> bool {
        self.read(|view| view.can_submit(), false)
    }

    #[cfg(test)]
    pub(crate) fn layout(&self, width: u32, height: u32) -> GreeterLayout {
        let fallback = {
            let mut view = GreeterView::new(false, false);
            view.set_unavailable();
            view.layout(width, height)
        };
        self.read(|view| view.layout(width, height), fallback)
    }

    /// Extract the bounded drawing inputs under the ledger lock. The caller
    /// may allocate and rasterize after the lock has been released.
    pub(crate) fn extract(&self) -> ExtractedFrame {
        self.authority.form_frame(self.handle)
    }

    /// Perform the final admission check for an extracted fillable frame at
    /// the synchronous backend commit point.
    pub(crate) fn admit_frame(&self, binding: &FrameBinding, output_id: u64) -> bool {
        self.authority.admit_frame(binding, output_id)
    }

    pub(crate) fn set_purpose(&mut self, purpose: GreeterPurpose) {
        self.write(|view| view.set_purpose(purpose), ());
    }

    pub(crate) fn set_challenge(&mut self, challenge: Option<GreeterChallenge>) {
        self.authority
            .form_set_challenge(self.handle, challenge, None);
    }

    pub(crate) fn set_greeter_challenge(
        &mut self,
        seat_generation: u32,
        challenge: Option<GreeterChallenge>,
    ) {
        self.authority
            .form_set_challenge(self.handle, challenge, Some(seat_generation));
    }

    pub(crate) fn set_unavailable(&mut self) {
        self.authority.close_form(self.handle);
    }

    pub(crate) fn set_insufficient_viewport(&mut self) {
        self.write(|view| view.set_insufficient_viewport(), ());
    }

    pub(crate) fn set_ready(&mut self) {
        self.write(|view| view.set_ready(), ());
    }

    pub(crate) fn show_login_unavailable(&mut self) {
        self.write(|view| view.show_login_unavailable(), ());
    }

    pub(crate) fn set_preparing(&mut self) {
        self.write(|view| view.set_preparing(), ());
    }

    pub(crate) fn set_unlock_identity(&mut self, account: &str) {
        self.write(|view| view.set_unlock_identity(account), ());
    }

    pub(crate) fn set_account(&mut self, account: &str) {
        self.edit(|view| view.set_account(account), ());
    }

    pub(crate) fn set_account_projection(
        &mut self,
        candidates: Vec<AccountCandidate>,
        single_account_eligible: bool,
        generation: u64,
    ) {
        self.write(
            |view| view.set_account_projection(candidates, single_account_eligible, generation),
            (),
        );
    }

    pub(crate) fn arm_first_open_exception(&mut self) {
        self.write(|view| view.arm_first_open_exception(), ());
    }

    pub(crate) fn selector_move(&mut self, delta: isize) -> bool {
        self.write(|view| view.selector_move(delta), false)
    }

    pub(crate) fn projection_generation(&self) -> u64 {
        self.read(|view| view.projection_generation(), 0)
    }

    pub(crate) fn selected_ref(&self) -> Option<String> {
        self.read(|view| view.selected_ref().map(str::to_string), None)
    }

    #[cfg(test)]
    pub(crate) fn account_candidates(&self) -> Vec<seatloom_core::AccountCandidate> {
        self.read(|view| view.account_candidates().to_vec(), Vec::new())
    }

    #[cfg(test)]
    pub(crate) fn two_field_direct(&self) -> bool {
        self.read(|view| view.two_field_direct(), false)
    }

    #[cfg(test)]
    pub(crate) fn selector_visible(&self) -> bool {
        self.read(|view| view.selector_visible(), false)
    }

    #[cfg(test)]
    pub(crate) fn avatar(&self) -> seatloom_core::greeter::AvatarState {
        self.read(
            |view| view.avatar(),
            seatloom_core::greeter::AvatarState::Default,
        )
    }

    pub(crate) fn type_char(&mut self, character: char) -> bool {
        self.edit(|view| view.type_char(character), false)
    }

    pub(crate) fn backspace(&mut self) -> bool {
        self.edit(|view| view.backspace(), false)
    }

    pub(crate) fn tab(&mut self, reverse: bool) -> bool {
        self.write(|view| view.tab(reverse), false)
    }

    pub(crate) fn activate(&mut self) -> Option<GreeterAction> {
        self.authority.form_activate(self.handle)
    }

    pub(crate) fn click(
        &mut self,
        width: u32,
        height: u32,
        x: u32,
        y: u32,
    ) -> Option<GreeterAction> {
        self.authority.form_click(self.handle, width, height, x, y)
    }

    #[cfg(test)]
    pub(crate) fn advance_to_secret(&mut self) -> bool {
        self.edit(|view| view.advance_to_secret(), false)
    }

    #[cfg(test)]
    pub(crate) fn submit(&mut self, challenge: GreeterChallenge) -> Option<GreeterSubmission> {
        self.edit(|view| view.submit(challenge), None)
    }

    pub(crate) fn cancel(&mut self) -> bool {
        self.authority.form_cancel(self.handle)
    }

    pub(crate) fn complete_success(&mut self, attempt_id: u64) -> bool {
        self.write(|view| view.complete_success(attempt_id), false)
    }

    pub(crate) fn complete_denied(&mut self, attempt_id: u64) -> bool {
        self.write(|view| view.complete_denied(attempt_id), false)
    }

    pub(crate) fn complete_unavailable(&mut self, attempt_id: u64) -> bool {
        self.write(|view| view.complete_unavailable(attempt_id), false)
    }

    pub(crate) fn complete_launch_failure(&mut self) -> bool {
        self.write(|view| view.complete_launch_failure(), false)
    }
}

struct ResourceObserver {
    attempt: Option<AttemptHandle>,
    blocking: bool,
    observer: SessionLeaseObserver,
}

struct Ledger {
    attempts: HashMap<u64, AttemptRecord>,
    resources: HashMap<u64, ResourceObserver>,
    form: Option<FormRecord>,
    next_id: u64,
    next_form: u64,
    current_owner: Option<u64>,
    next_owner: u64,
    next_resource: u64,
    view_generation: u64,
    clock: MonoClock,
    stopped: bool,
    #[cfg(test)]
    before_commit_final_clock: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl Ledger {
    fn now(&self) -> Instant {
        (self.clock)()
    }

    /// Single termination primitive: seal the matching current form
    /// generation, clear its fields and frozen credentials, remove its
    /// challenge and publication eligibility, revoke the attempt, clear any
    /// pending request and record the terminal disposition and settlement
    /// ownership. Stale or already-settled handles never touch a newer form.
    fn terminate_attempt_locked(
        &mut self,
        handle: AttemptHandle,
        disposition: Disposition,
    ) -> bool {
        self.terminate_attempt_with_recovery_locked(handle, disposition, None)
    }

    fn terminate_attempt_recovering_locked(
        &mut self,
        handle: AttemptHandle,
        disposition: Disposition,
    ) -> bool {
        self.terminate_attempt_with_recovery_locked(handle, disposition, recovery_kind(disposition))
    }

    fn terminate_attempt_with_recovery_locked(
        &mut self,
        handle: AttemptHandle,
        disposition: Disposition,
        recovery: Option<PendingRecoveryKind>,
    ) -> bool {
        let Some(record) = self.attempt(handle) else {
            return false;
        };
        if matches!(record.state, AttemptState::Settled | AttemptState::Settling) {
            return false;
        }
        let form_handle = record.form_handle;
        let already_reported = record.disposition.is_some();
        let current_view_generation = self.view_generation;
        let pending = if already_reported {
            None
        } else {
            recovery.and_then(|kind| {
                self.form
                    .as_ref()
                    .filter(|form| form.handle == form_handle && !form.closed)
                    .and_then(|form| {
                        form.pending_recovery_candidate(kind, Some(handle), current_view_generation)
                    })
            })
        };
        let changed = if already_reported {
            if let Some(record) = self.attempt_mut(handle) {
                record.clear_sensitive();
            }
            false
        } else {
            let Some(record) = self.attempt_mut(handle) else {
                return false;
            };
            record.revoke_locked(disposition);
            record.disposition = Some(disposition);
            true
        };
        if let Some(form) = self
            .form
            .as_mut()
            .filter(|form| form.handle == form_handle && !form.closed)
        {
            if let Some(pending) = pending {
                form.pending_recovery = Some(pending);
            }
            form.close(close_presentation(disposition));
        }
        self.mark_revoked_resources_blocking();
        changed
    }

    /// Seal a current form generation that has no live attempt record (for
    /// example, immediate static-configuration rejection before attempt
    /// creation).
    fn seal_form_locked(&mut self, handle: FormHandle, presentation: FormClose) -> bool {
        self.seal_form_with_recovery_locked(handle, presentation, None)
    }

    fn seal_form_for_recovery_locked(
        &mut self,
        handle: FormHandle,
        presentation: FormClose,
        kind: PendingRecoveryKind,
    ) -> bool {
        self.seal_form_with_recovery_locked(handle, presentation, Some(kind))
    }

    fn seal_form_with_recovery_locked(
        &mut self,
        handle: FormHandle,
        presentation: FormClose,
        recovery: Option<PendingRecoveryKind>,
    ) -> bool {
        let Some(attempt) = self
            .form
            .as_ref()
            .filter(|form| form.handle == handle && !form.closed)
            .map(|form| form.attempt)
        else {
            return false;
        };
        if let Some(attempt) = attempt {
            let disposition = match presentation {
                FormClose::Cancelled => Disposition::Cancelled,
                FormClose::Denied => Disposition::Denied,
                FormClose::Unavailable => Disposition::Rejected,
            };
            self.terminate_attempt_with_recovery_locked(attempt, disposition, recovery);
        } else {
            let current_view_generation = self.view_generation;
            let pending = recovery.and_then(|kind| {
                self.form
                    .as_ref()
                    .filter(|form| form.handle == handle && !form.closed)
                    .and_then(|form| {
                        form.pending_recovery_candidate(kind, None, current_view_generation)
                    })
            });
            if let Some(form) = self
                .form
                .as_mut()
                .filter(|form| form.handle == handle && !form.closed)
            {
                if let Some(pending) = pending {
                    form.pending_recovery = Some(pending);
                }
                form.close(presentation);
            }
        }
        true
    }

    /// The single deadline, view-generation and seat-generation decision for
    /// form access. It returns whether `handle` still addresses the current
    /// form record and whether that record is open, and atomically revokes,
    /// clears the credentials, closes the fields and invalidates the challenge
    /// when the original deadline has elapsed or a generation changed.
    fn guard_form(&mut self, now: Instant, handle: FormHandle) -> (FormAccess, bool) {
        let view_generation = self.view_generation;
        let Some(form) = self.form.as_ref() else {
            return (FormAccess::NotCurrent, false);
        };
        if form.handle != handle {
            return (FormAccess::NotCurrent, false);
        }
        if form.closed {
            return (FormAccess::Closed, false);
        }
        let deadline_passed = form.deadline.is_some_and(|deadline| now >= deadline);
        let view_stale = form.view_generation != view_generation;
        let seat_stale = form.seat_generation.is_some_and(|form_generation| {
            form.attempt
                .and_then(|attempt| {
                    self.attempts
                        .get(&attempt.id)
                        .filter(|record| record.handle == attempt)
                        .map(|record| record.seat_generation)
                })
                .is_some_and(|generation| {
                    generation.is_some_and(|generation| generation != form_generation)
                })
        });
        if !(deadline_passed || view_stale || seat_stale) {
            return (FormAccess::Open, false);
        }
        let disposition = if deadline_passed {
            Disposition::Expired
        } else {
            Disposition::Stale
        };
        let recoverable = deadline_passed && !view_stale && !seat_stale;
        let attempt = self.form.as_ref().and_then(|form| form.attempt);
        if let Some(attempt_handle) = attempt {
            if recoverable {
                self.terminate_attempt_recovering_locked(attempt_handle, disposition);
            } else {
                self.terminate_attempt_locked(attempt_handle, disposition);
            }
        } else if recoverable {
            self.seal_form_for_recovery_locked(
                handle,
                close_presentation(disposition),
                PendingRecoveryKind::LoginUnavailable,
            );
        } else {
            self.seal_form_locked(handle, close_presentation(disposition));
        }
        (FormAccess::Closed, true)
    }

    /// `Ledger::expire_due` delegates every deadline decision to the single
    /// form-access gate rather than keeping a second `now >= deadline` branch.
    fn expire_due(&mut self, now: Instant) -> bool {
        let Some(handle) = self.form.as_ref().map(|form| form.handle) else {
            return false;
        };
        self.guard_form(now, handle).1
    }

    fn open_form(
        &mut self,
        seat_id: u64,
        rescue_available: bool,
        osk_available: bool,
    ) -> FormHandle {
        let previous = self.form.take();
        let handle = self.next_form_handle(seat_id);
        self.form = Some(FormRecord {
            handle,
            owner_token: self.current_owner,
            view_generation: self.view_generation,
            seat_generation: None,
            view: GreeterView::new(rescue_available, osk_available),
            attempt: None,
            deadline: None,
            closed: false,
            credential_version: 0,
            frozen: None,
            candidate: 0,
            delivered_outputs: std::collections::HashSet::new(),
            route: None,
            pending_recovery: None,
        });
        drop(previous);
        handle
    }

    /// Claim this display-manager generation. Owner registration, orphan
    /// adoption and taking over any sealed pending form share one ledger
    /// transaction so there is no window in which a replacement could open a
    /// fresh form over an unsettled recovery intent.
    fn claim_owner_locked(
        &mut self,
        seat_id: u64,
        rescue_available: bool,
        osk_available: bool,
    ) -> (u64, FormHandle, Vec<AttemptSnapshot>) {
        self.next_owner += 1;
        let owner_token = self.next_owner;
        self.current_owner = Some(owner_token);
        let orphans = self.adopt_orphans_locked(seat_id, owner_token);
        let handle = match self.form.as_mut() {
            Some(form) if form.pending_recovery.is_some() => {
                form.owner_token = Some(owner_token);
                form.handle
            }
            _ => {
                let handle = self.open_form(seat_id, rescue_available, osk_available);
                if let Some(form) = self.form.as_mut() {
                    form.owner_token = Some(owner_token);
                }
                handle
            }
        };
        (owner_token, handle, orphans)
    }

    /// Reattach every unsettled attempt owned by a previous generation and
    /// revoke its live state without deleting any pending recovery intent.
    fn adopt_orphans_locked(&mut self, seat_id: u64, owner_token: u64) -> Vec<AttemptSnapshot> {
        let handles: Vec<AttemptHandle> = self
            .attempts
            .values_mut()
            .filter(|record| {
                record.seat_id == seat_id
                    && !record.owner_present
                    && record.state != AttemptState::Settled
            })
            .map(|record| {
                record.owner_present = true;
                record.owner_token = owner_token;
                record.handle
            })
            .collect();
        for handle in &handles {
            self.terminate_attempt_locked(*handle, Disposition::Suppress);
        }
        let orphans = handles
            .iter()
            .filter_map(|handle| self.attempt(*handle).map(AttemptRecord::snapshot))
            .collect();
        self.mark_revoked_resources_blocking();
        orphans
    }

    /// Replace the current form with a fresh handle only when `handle` still
    /// addresses it and the authority-side publication conditions hold. A
    /// superseded handle is refused without touching the current record.
    fn reopen_form(
        &mut self,
        seat_id: u64,
        handle: FormHandle,
        except: Option<AttemptHandle>,
    ) -> Option<FormHandle> {
        let now = self.now();
        let (access, _) = self.guard_form(now, handle);
        if access == FormAccess::NotCurrent {
            return None;
        }
        if self
            .form
            .as_ref()
            .is_some_and(|form| form.frozen.is_some() || form.pending_recovery.is_some())
        {
            return None;
        }
        if self.has_unsettled_locked(except) || self.pending_close_locked() {
            return None;
        }
        let previous = self.form.take();
        let inflight_attempt = previous.as_ref().and_then(|form| form.attempt);
        let next = self.next_form_handle(seat_id);
        let view = previous
            .map(|form| form.view)
            .unwrap_or_else(|| GreeterView::new(false, false));
        self.form = Some(FormRecord {
            handle: next,
            owner_token: self.current_owner,
            view_generation: self.view_generation,
            seat_generation: None,
            view,
            attempt: None,
            deadline: None,
            closed: false,
            credential_version: 0,
            frozen: None,
            candidate: 0,
            delivered_outputs: std::collections::HashSet::new(),
            route: None,
            pending_recovery: None,
        });
        if let Some(attempt) = inflight_attempt {
            self.terminate_attempt_locked(attempt, Disposition::Stale);
        }
        Some(next)
    }

    fn next_form_handle(&mut self, seat_id: u64) -> FormHandle {
        self.next_form += 1;
        let id = self.next_form;
        let nonce = id
            .wrapping_mul(6364136223846793005)
            .wrapping_add(0x51a7_0000_0000_0002)
            ^ seat_id.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        FormHandle { id, nonce }
    }

    fn mark_revoked_resources_blocking(&mut self) {
        let attempts = &self.attempts;
        for resource in self.resources.values_mut() {
            if let Some(handle) = resource.attempt {
                if attempts.get(&handle.id).is_some_and(|record| {
                    record.handle == handle
                        && (matches!(record.state, AttemptState::Revoked | AttemptState::Settling)
                            || record.disposition.is_some())
                }) {
                    resource.blocking = true;
                }
            }
        }
    }

    fn next_deadline(&self) -> Option<Instant> {
        let attempt_deadline = self
            .attempts
            .values()
            .filter(|record| record.live())
            .map(|record| record.deadline)
            .min();
        let form_deadline = self
            .form
            .as_ref()
            .filter(|form| !form.closed)
            .and_then(|form| form.deadline);
        match (attempt_deadline, form_deadline) {
            (Some(left), Some(right)) => Some(left.min(right)),
            (Some(deadline), None) | (None, Some(deadline)) => Some(deadline),
            (None, None) => None,
        }
    }

    fn attempt(&self, handle: AttemptHandle) -> Option<&AttemptRecord> {
        self.attempts
            .get(&handle.id)
            .filter(|record| record.handle == handle)
    }

    fn attempt_mut(&mut self, handle: AttemptHandle) -> Option<&mut AttemptRecord> {
        self.attempts
            .get_mut(&handle.id)
            .filter(|record| record.handle == handle)
    }

    /// Guard the single form record that owns the attempt, using the same
    /// deadline/generation decision as every other form access.
    fn guard_attempt(&mut self, now: Instant, handle: AttemptHandle) -> Option<(FormAccess, bool)> {
        let form_handle = self.attempt(handle)?.form_handle;
        Some(self.guard_form(now, form_handle))
    }

    /// The account frozen when this attempt was submitted. Subsequent
    /// consumption (submission gate, PAM claim) reads this binding instead of
    /// re-reading mutable form fields.
    fn frozen_account_for(&self, handle: AttemptHandle) -> Option<String> {
        let form_handle = self.attempt(handle)?.form_handle;
        self.form
            .as_ref()
            .filter(|form| form.handle == form_handle)
            .and_then(|form| form.frozen.as_ref())
            .filter(|frozen| frozen.attempt == handle)
            .map(|frozen| frozen.account.clone())
    }

    fn has_unsettled_locked(&self, except: Option<AttemptHandle>) -> bool {
        self.attempts.values().any(|record| {
            if Some(record.handle) == except {
                return false;
            }
            matches!(record.state, AttemptState::Revoked | AttemptState::Settling)
                || (record.live() && !record.owner_present)
        })
    }

    fn pending_close_locked(&self) -> bool {
        self.resources
            .values()
            .any(|resource| resource.blocking && !resource.observer.is_closed())
    }

    /// Revoke a still-live attempt inside the transaction through the single
    /// termination primitive. Returns whether the attempt transitioned to
    /// revoked.
    fn revoke_live_attempt(&mut self, handle: AttemptHandle, disposition: Disposition) -> bool {
        self.terminate_attempt_recovering_locked(handle, disposition)
    }

    fn any_resource_open_for(&self, handle: AttemptHandle) -> bool {
        self.resources
            .values()
            .filter(|resource| resource.attempt == Some(handle))
            .any(|resource| !resource.observer.is_closed())
    }
}

struct Shared {
    ledger: Mutex<Ledger>,
    changed: Condvar,
}

/// Seat/service-level authority shared by every display-manager generation
/// and the Starter worker for one Seat.
pub struct RevocationAuthority {
    seat_id: u64,
    shared: Arc<Shared>,
    deadline: Option<JoinHandle<()>>,
}

impl RevocationAuthority {
    pub fn for_seat(seat_id: u64) -> Arc<Self> {
        Self::with_clock(seat_id, Arc::new(Instant::now))
    }

    pub(crate) fn with_clock(seat_id: u64, clock: MonoClock) -> Arc<Self> {
        let shared = Arc::new(Shared {
            ledger: Mutex::new(Ledger {
                attempts: HashMap::new(),
                resources: HashMap::new(),
                form: None,
                next_id: 0,
                next_form: 0,
                current_owner: None,
                next_owner: 0,
                next_resource: 0,
                view_generation: 0,
                clock,
                stopped: false,
                #[cfg(test)]
                before_commit_final_clock: None,
            }),
            changed: Condvar::new(),
        });
        let weak = Arc::downgrade(&shared);
        let deadline = thread::Builder::new()
            .name(format!("seatloom-deadline-{seat_id}"))
            .spawn(move || deadline_loop(weak))
            .expect("spawn deadline context");
        Arc::new(RevocationAuthority {
            seat_id,
            shared,
            deadline: Some(deadline),
        })
    }

    pub fn seat_id(&self) -> u64 {
        self.seat_id
    }

    #[cfg(test)]
    pub(crate) fn set_clock(&self, clock: MonoClock) {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        ledger.clock = clock;
        self.shared.changed.notify_all();
    }

    #[cfg(test)]
    pub(crate) fn advance_clock(&self, delta: Duration) {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        let current = ledger.clock.clone();
        ledger.clock = Arc::new(move || current() + delta);
        drop(ledger);
        self.shared.changed.notify_all();
    }

    /// Install a test hook that runs inside the linearized begin-auth
    /// transaction after all preparation and before the final monotonic clock
    /// sample. The hook may advance an external manual clock directly; it
    /// must not call back into this authority.
    #[cfg(test)]
    pub(crate) fn set_before_commit_final_clock(&self, hook: impl Fn() + Send + Sync + 'static) {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        ledger.before_commit_final_clock = Some(Arc::new(hook));
    }

    pub(crate) fn now(&self) -> Instant {
        self.shared.ledger.lock().expect("revocation ledger").now()
    }

    pub(crate) fn next_view_generation(&self) -> u64 {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        ledger.view_generation += 1;
        ledger.view_generation
    }

    pub(crate) fn view_generation(&self) -> u64 {
        self.shared
            .ledger
            .lock()
            .expect("revocation ledger")
            .view_generation
    }

    /// Create the initial form record for this Seat. Fillable form entries use
    /// `form_reopen` so every published form gets a fresh handle.
    #[cfg(test)]
    pub(crate) fn open_form(&self, rescue_available: bool, osk_available: bool) -> FormHandle {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        let handle = ledger.open_form(self.seat_id, rescue_available, osk_available);
        drop(ledger);
        self.shared.changed.notify_all();
        handle
    }

    /// Register this display-manager generation and, in one ledger
    /// transaction, adopt every orphan attempt and take over an existing
    /// pending recovery form instead of overwriting it. Only when the seat
    /// has no pending recovery intent is a fresh form generation created.
    pub(crate) fn claim_owner(
        &self,
        rescue_available: bool,
        osk_available: bool,
    ) -> (u64, FormHandle, Vec<AttemptSnapshot>) {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        let (owner_token, handle, orphans) =
            ledger.claim_owner_locked(self.seat_id, rescue_available, osk_available);
        drop(ledger);
        self.shared.changed.notify_all();
        (owner_token, handle, orphans)
    }

    pub(crate) fn is_current_owner(&self, owner_token: u64) -> bool {
        let ledger = self.shared.ledger.lock().expect("revocation ledger");
        ledger.current_owner == Some(owner_token)
    }

    #[cfg(test)]
    pub(crate) fn open_test_form(&self, account: &str) -> FormHandle {
        let handle = self.open_form(false, false);
        self.form_write(handle, |form| form.view.set_account(account));
        handle
    }

    /// Re-key the current form record with a new handle when the requested
    /// handle is still current and no unsettled work blocks publication. The
    /// view state is moved, never copied, so there is still exactly one
    /// authoritative form and credential record.
    pub(crate) fn form_reopen(
        &self,
        handle: FormHandle,
        except: Option<AttemptHandle>,
    ) -> Option<FormHandle> {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        let next = ledger.reopen_form(self.seat_id, handle, except);
        drop(ledger);
        self.shared.changed.notify_all();
        next
    }

    pub(crate) fn has_pending_recovery(&self) -> bool {
        let ledger = self.shared.ledger.lock().expect("revocation ledger");
        ledger
            .form
            .as_ref()
            .is_some_and(|form| form.pending_recovery.is_some())
    }

    /// Register the recovery intent and seal the form in one ledger
    /// transaction when it is still the current form generation. Repeated
    /// reports or a superseded handle leave the current record untouched.
    pub(crate) fn seal_form_for_recovery(
        &self,
        handle: FormHandle,
        kind: PendingRecoveryKind,
    ) -> bool {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        let presentation = match kind {
            PendingRecoveryKind::LoginUnavailable => FormClose::Unavailable,
            PendingRecoveryKind::Cancelled => FormClose::Cancelled,
        };
        let now = ledger.now();
        let (access, changed) = ledger.guard_form(now, handle);
        let sealed = if !changed && access == FormAccess::Open {
            ledger.seal_form_for_recovery_locked(handle, presentation, kind)
        } else {
            false
        };
        drop(ledger);
        if changed || sealed {
            self.shared.changed.notify_all();
        }
        sealed
    }

    /// Terminate a pre-challenge Login attempt through the single authority
    /// operation, capturing the old route and recovery kind before sealing.
    pub(crate) fn revoke_pre_challenge(
        &self,
        handle: AttemptHandle,
        disposition: Disposition,
    ) -> bool {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        let changed = match recovery_kind(disposition) {
            Some(_) => ledger.terminate_attempt_recovering_locked(handle, disposition),
            None => ledger.terminate_attempt_locked(handle, disposition),
        };
        drop(ledger);
        if changed {
            self.shared.changed.notify_all();
        }
        changed
    }

    /// Consume the recorded recovery intent only when the Engine still owns
    /// the expected Greeter route. The ledger is held only for this bounded
    /// check, input-challenge rotation and one form-record replacement.
    pub(crate) fn commit_pending_recovery(
        &self,
        owner_token: u64,
        engine: &mut Engine,
    ) -> Option<FormHandle> {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        let pending = ledger
            .form
            .as_ref()
            .and_then(|form| form.pending_recovery)?;
        let form = ledger.form.as_ref()?;
        if ledger.current_owner != Some(owner_token)
            || form.owner_token != Some(owner_token)
            || form.handle != pending.handle
            || !form.closed
            || pending.view_generation != ledger.view_generation
            || engine.seat_id() != self.seat_id
            || engine.system().state() != SeatState::Greeter
            || engine.system().lifecycle().effects_sealed()
            || engine.system().lifecycle().seat_generation() != pending.seat_generation
            || engine.system().trusted_challenge()
                != Some((pending.challenge.id, pending.challenge.generation))
        {
            return None;
        }
        let step = engine.system_mut().rotate_greeter_challenge(
            pending.seat_generation,
            (pending.challenge.id, pending.challenge.generation),
        );
        if step.reason.is_some() {
            return None;
        }
        let (new_id, new_generation) = engine.system().trusted_challenge()?;
        let new_challenge = GreeterChallenge {
            id: new_id,
            generation: new_generation,
        };
        if new_challenge == pending.challenge {
            return None;
        }
        let previous = ledger.form.take()?;
        let mut view = previous.view;
        view.set_purpose(GreeterPurpose::Login);
        match pending.kind {
            PendingRecoveryKind::LoginUnavailable => view.show_login_unavailable(),
            PendingRecoveryKind::Cancelled => {
                if view.phase() != GreeterPhase::Cancelled && !view.cancel() {
                    view.set_ready();
                }
            }
        }
        view.set_challenge(Some(new_challenge));
        let handle = ledger.next_form_handle(self.seat_id);
        ledger.form = Some(FormRecord {
            handle,
            owner_token: Some(owner_token),
            view_generation: ledger.view_generation,
            seat_generation: None,
            view,
            attempt: None,
            deadline: None,
            closed: false,
            credential_version: 0,
            frozen: None,
            candidate: 0,
            delivered_outputs: std::collections::HashSet::new(),
            route: Some(FormRoute {
                seat_generation: pending.seat_generation,
                challenge: new_challenge,
            }),
            pending_recovery: None,
        });
        drop(ledger);
        self.shared.changed.notify_all();
        Some(handle)
    }

    /// Consume the pending recovery intent as part of a proven device resume.
    /// The caller holds the start gate and the Engine lock. The same bounded
    /// ledger lock rechecks the current owner, pending intent, cleanup facts
    /// and the accepted Resume ticket, then finishes the ticket and installs
    /// one clean form generation bound to the route issued by `resume_finish`.
    pub(crate) fn settle_pending_resume(
        &self,
        owner_token: u64,
        engine: &mut Engine,
        target: ResumeTarget,
        device_generation: u32,
        publication: PublicationGate,
        binding: &ResumeTargetBinding,
    ) -> Option<FormHandle> {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        let pending = ledger
            .form
            .as_ref()
            .and_then(|form| form.pending_recovery)?;
        let ready = {
            let form = ledger.form.as_ref()?;
            ledger.current_owner == Some(owner_token)
                && form.owner_token == Some(owner_token)
                && form.handle == pending.handle
                && form.closed
                && form.candidate == binding.candidate
                && !form.delivered_outputs.is_empty()
                && binding.owner_token == owner_token
                && binding.handle == pending.handle
                && binding.view_generation == pending.view_generation
                && binding.seat_generation == pending.seat_generation
                && binding.challenge == pending.challenge
                && binding.attempt == pending.attempt
                && binding.kind == pending.kind
                && binding.device_generation == device_generation
                && engine.output_generation(binding.output_id) == Some(binding.output_generation)
                && pending.view_generation == ledger.view_generation
                && !ledger.has_unsettled_locked(None)
                && !ledger.pending_close_locked()
                && publication.allow()
                && target == ResumeTarget::Greeter
                && engine.seat_id() == self.seat_id
                && engine.system().state() == SeatState::Paused
                && engine.system().lifecycle().effects_sealed()
                && engine.resume_is_pending(target, device_generation)
                && engine.system().lifecycle().device_generation() == device_generation
                && engine.system().lifecycle().seat_generation() == pending.seat_generation
        };
        if !ready {
            return None;
        }
        let step = engine.resume_finish(target, device_generation);
        if step.state != SeatState::Greeter || step.reason.is_some() {
            return None;
        }
        let (new_id, new_generation) = engine.system().trusted_challenge()?;
        let new_challenge = GreeterChallenge {
            id: new_id,
            generation: new_generation,
        };
        if new_challenge == pending.challenge {
            return None;
        }
        let previous = ledger.form.take()?;
        let mut view = previous.view;
        view.set_purpose(GreeterPurpose::Login);
        match pending.kind {
            PendingRecoveryKind::LoginUnavailable => view.show_login_unavailable(),
            PendingRecoveryKind::Cancelled => {
                if view.phase() != GreeterPhase::Cancelled && !view.cancel() {
                    view.set_ready();
                }
            }
        }
        view.set_challenge(Some(new_challenge));
        let handle = ledger.next_form_handle(self.seat_id);
        ledger.form = Some(FormRecord {
            handle,
            owner_token: Some(owner_token),
            view_generation: ledger.view_generation,
            seat_generation: None,
            view,
            attempt: None,
            deadline: None,
            closed: false,
            credential_version: 0,
            frozen: None,
            candidate: 0,
            delivered_outputs: std::collections::HashSet::new(),
            route: Some(FormRoute {
                seat_generation: pending.seat_generation,
                challenge: new_challenge,
            }),
            pending_recovery: None,
        });
        drop(ledger);
        self.shared.changed.notify_all();
        Some(handle)
    }

    /// Account frozen by the active submission for this attempt. The submit
    /// transaction consumes this snapshot and never re-reads mutable fields.
    pub(crate) fn frozen_account(&self, handle: AttemptHandle) -> Option<String> {
        let ledger = self.shared.ledger.lock().expect("revocation ledger");
        ledger.form.as_ref().and_then(|form| {
            form.frozen
                .as_ref()
                .filter(|frozen| frozen.attempt == handle)
                .map(|frozen| frozen.account.clone())
        })
    }

    /// The single linearized read operation on the form record. When the
    /// handle is no longer current it returns `None`; when the form was closed
    /// by the deadline or a stale generation it returns the cleared state.
    fn form_read<R>(&self, handle: FormHandle, op: impl FnOnce(&FormRecord) -> R) -> Option<R> {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        let now = ledger.now();
        let (access, changed) = ledger.guard_form(now, handle);
        let result = match access {
            FormAccess::NotCurrent => None,
            _ => ledger
                .form
                .as_ref()
                .filter(|form| form.handle == handle)
                .map(op),
        };
        drop(ledger);
        if changed {
            self.shared.changed.notify_all();
        }
        result
    }

    /// The single linearized edit operation on the form record. It refuses
    /// every write once the deadline elapsed or a generation changed; the
    /// refusal runs the same revoke/clear path before returning `None`.
    fn form_write<R>(
        &self,
        handle: FormHandle,
        op: impl FnOnce(&mut FormRecord) -> R,
    ) -> Option<R> {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        let now = ledger.now();
        let (access, changed) = ledger.guard_form(now, handle);
        let result = if changed || access != FormAccess::Open {
            None
        } else {
            ledger
                .form
                .as_mut()
                .filter(|form| form.handle == handle)
                .map(|form| {
                    let result = op(form);
                    form.invalidate_candidates();
                    result
                })
        };
        drop(ledger);
        if changed {
            self.shared.changed.notify_all();
        }
        result
    }

    fn form_set_challenge(
        &self,
        handle: FormHandle,
        challenge: Option<GreeterChallenge>,
        seat_generation: Option<u32>,
    ) {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        let now = ledger.now();
        let (access, changed) = ledger.guard_form(now, handle);
        if !changed && access == FormAccess::Open {
            if let Some(form) = ledger.form.as_mut().filter(|form| form.handle == handle) {
                form.view.set_challenge(challenge);
                form.route = match (challenge, seat_generation) {
                    (Some(challenge), Some(seat_generation))
                        if form.view.purpose() == GreeterPurpose::Login =>
                    {
                        Some(FormRoute {
                            seat_generation,
                            challenge,
                        })
                    }
                    _ => None,
                };
                form.invalidate_candidates();
            }
        }
        drop(ledger);
        if changed {
            self.shared.changed.notify_all();
        }
    }

    /// Cancel the current form in one authority operation: seal its
    /// generation, clear fields and credentials, drop the challenge and record
    /// a cancelled terminal disposition for any bound attempt. A superseded or
    /// already closed handle returns false without touching a newer form.
    fn form_cancel(&self, handle: FormHandle) -> bool {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        let now = ledger.now();
        let (access, changed) = ledger.guard_form(now, handle);
        let cancelled = if !changed && access == FormAccess::Open {
            let attempt = ledger
                .form
                .as_ref()
                .filter(|form| form.handle == handle)
                .and_then(|form| form.attempt);
            match attempt {
                Some(attempt) => ledger.terminate_attempt_locked(attempt, Disposition::Cancelled),
                None => ledger.seal_form_locked(handle, FormClose::Cancelled),
            }
        } else {
            false
        };
        drop(ledger);
        if changed || cancelled {
            self.shared.changed.notify_all();
        }
        cancelled
    }

    /// Seal the current form generation as unavailable (clearing fields,
    /// secret, challenge and frozen state). If this generation was already
    /// closed in a non-fillable phase such as `Preparing`, it transitions in
    /// place to `Unavailable` while remaining closed.
    pub(crate) fn close_form(&self, handle: FormHandle) -> bool {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        let now = ledger.now();
        let (access, changed) = ledger.guard_form(now, handle);
        let sealed = if !changed && access == FormAccess::Open {
            ledger.seal_form_locked(handle, FormClose::Unavailable)
        } else if access == FormAccess::Closed {
            if let Some(form) = ledger.form.as_mut().filter(|form| {
                form.handle == handle && form.view.phase() != GreeterPhase::Unavailable
            }) {
                form.close(FormClose::Unavailable);
                true
            } else {
                false
            }
        } else {
            false
        };
        drop(ledger);
        if changed || sealed {
            self.shared.changed.notify_all();
        }
        changed || sealed
    }

    /// The single linearized credential-editing operation. It refuses every
    /// edit while an accepted submission has frozen the credential version.
    /// Every performed edit advances the version the submission bound.
    fn form_edit<R>(&self, handle: FormHandle, op: impl FnOnce(&mut FormRecord) -> R) -> Option<R> {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        let now = ledger.now();
        let (access, changed) = ledger.guard_form(now, handle);
        let result = if changed || access != FormAccess::Open {
            None
        } else if let Some(form) = ledger.form.as_mut().filter(|form| form.handle == handle) {
            if form.frozen.is_some() {
                None
            } else {
                let result = op(form);
                form.credential_version = form.credential_version.wrapping_add(1);
                form.invalidate_candidates();
                Some(result)
            }
        } else {
            None
        };
        drop(ledger);
        if changed {
            self.shared.changed.notify_all();
        }
        result
    }

    /// Activate the focused control on the form. While a submission has frozen
    /// the credential version, only Cancel may activate so user cancellation
    /// remains unconditionally allowed without permitting any credential edit.
    fn form_activate(&self, handle: FormHandle) -> Option<GreeterAction> {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        let now = ledger.now();
        let (access, changed) = ledger.guard_form(now, handle);
        let result = if changed || access != FormAccess::Open {
            None
        } else if let Some(form) = ledger.form.as_mut().filter(|form| form.handle == handle) {
            if form.frozen.is_some() {
                if form.view.focus() == GreeterFocus::Cancel {
                    let action = form.view.activate();
                    if action.is_some() {
                        form.invalidate_candidates();
                    }
                    action
                } else {
                    None
                }
            } else {
                let action = form.view.activate();
                form.credential_version = form.credential_version.wrapping_add(1);
                form.invalidate_candidates();
                action
            }
        } else {
            None
        };
        drop(ledger);
        if changed {
            self.shared.changed.notify_all();
        }
        result
    }

    /// Handle a pointer click on the form. While a submission has frozen the
    /// credential version, only a click on the Cancel button is allowed; every
    /// credential-editing click is refused without mutating the form.
    fn form_click(
        &self,
        handle: FormHandle,
        width: u32,
        height: u32,
        x: u32,
        y: u32,
    ) -> Option<GreeterAction> {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        let now = ledger.now();
        let (access, changed) = ledger.guard_form(now, handle);
        let result = if changed || access != FormAccess::Open {
            None
        } else if let Some(form) = ledger.form.as_mut().filter(|form| form.handle == handle) {
            if form.frozen.is_some() {
                let layout = form.view.layout(width, height);
                let cancel = layout.cancel;
                if x >= cancel.x
                    && y >= cancel.y
                    && x < cancel.x.saturating_add(cancel.width)
                    && y < cancel.y.saturating_add(cancel.height)
                {
                    let action = form.view.click(width, height, x, y);
                    if action.is_some() {
                        form.invalidate_candidates();
                    }
                    action
                } else {
                    None
                }
            } else {
                let action = form.view.click(width, height, x, y);
                form.credential_version = form.credential_version.wrapping_add(1);
                form.invalidate_candidates();
                action
            }
        } else {
            None
        };
        drop(ledger);
        if changed {
            self.shared.changed.notify_all();
        }
        result
    }

    /// Extract bounded drawing data under the ledger lock. Pixel allocation
    /// and rasterization happen after the lock is released.
    pub(crate) fn form_frame(&self, handle: FormHandle) -> ExtractedFrame {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        let now = ledger.now();
        let (access, changed) = ledger.guard_form(now, handle);
        let extracted = match access {
            FormAccess::NotCurrent => ExtractedFrame::denied(handle),
            _ => ledger
                .form
                .as_mut()
                .filter(|form| form.handle == handle)
                .map(|form| {
                    let fillable = !form.closed
                        && matches!(
                            form.view.phase(),
                            GreeterPhase::Ready | GreeterPhase::Failed | GreeterPhase::Cancelled
                        );
                    form.invalidate_candidates();
                    form.extracted(fillable)
                })
                .unwrap_or_else(|| ExtractedFrame::denied(handle)),
        };
        drop(ledger);
        if changed {
            self.shared.changed.notify_all();
        }
        extracted
    }

    /// Capture the clean Greeter target for a pending pre-challenge recovery
    /// intent under one bounded ledger lock. The snapshot carries only
    /// presentation facts from the sealed record; the pending row is never
    /// reopened and no challenge is issued or bound here.
    pub(crate) fn capture_resume_target(
        &self,
        owner_token: u64,
        device_generation: u32,
        output_id: u64,
        output_generation: u32,
    ) -> Option<ResumeTargetCandidate> {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        let (pending, snapshot) = {
            let form = ledger.form.as_ref()?;
            let pending = form.pending_recovery?;
            if ledger.current_owner != Some(owner_token)
                || form.owner_token != Some(owner_token)
                || form.handle != pending.handle
                || !form.closed
                || form.deadline.is_some()
                || pending.view_generation != ledger.view_generation
                || ledger.has_unsettled_locked(None)
                || ledger.pending_close_locked()
            {
                return None;
            }
            (pending, RecoverySnapshot::from_view(&form.view))
        };
        let form = ledger.form.as_mut()?;
        form.invalidate_candidates();
        let candidate = form.candidate;
        let target = ResumeTargetCandidate {
            frame: snapshot.into_view(pending.kind).frame(),
            binding: ResumeTargetBinding {
                owner_token,
                handle: pending.handle,
                view_generation: pending.view_generation,
                seat_generation: pending.seat_generation,
                challenge: pending.challenge,
                attempt: pending.attempt,
                kind: pending.kind,
                device_generation,
                output_id,
                output_generation,
                candidate,
            },
        };
        drop(ledger);
        self.shared.changed.notify_all();
        Some(target)
    }

    /// Final admission of one pending-resume target frame at the synchronous
    /// backend commit point. Re-checking the current owner, the sealed pending
    /// binding and the per-output delivery slot happens in the same bounded
    /// ledger lock; a rejected candidate leaves no state behind.
    pub(crate) fn admit_resume_target(
        &self,
        binding: &ResumeTargetBinding,
        output_id: u64,
    ) -> bool {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        let now = ledger.now();
        let (access, changed) = ledger.guard_form(now, binding.handle);
        let view_generation = ledger.view_generation;
        let ready = access == FormAccess::Closed
            && ledger.current_owner == Some(binding.owner_token)
            && view_generation == binding.view_generation
            && !ledger.has_unsettled_locked(None)
            && !ledger.pending_close_locked();
        let admitted = ready
            && ledger.form.as_mut().is_some_and(|form| {
                let current = form.handle == binding.handle
                    && form.owner_token == Some(binding.owner_token)
                    && form.closed
                    && form.view_generation == binding.view_generation
                    && form.candidate == binding.candidate
                    && form.pending_recovery.is_some_and(|pending| {
                        pending.handle == binding.handle
                            && pending.view_generation == binding.view_generation
                            && pending.seat_generation == binding.seat_generation
                            && pending.challenge == binding.challenge
                            && pending.attempt == binding.attempt
                            && pending.kind == binding.kind
                    });
                current && form.delivered_outputs.insert(output_id)
            });
        drop(ledger);
        if changed {
            self.shared.changed.notify_all();
        }
        admitted
    }

    /// Final admission of one extracted fillable frame at the synchronous
    /// backend commit point. The ledger is held only for this bounded check
    /// and does not enqueue a reusable ticket: a rejected candidate leaves
    /// no state behind, a delivered candidate is recorded per output so the
    /// same extraction can reach each output at most once.
    pub(crate) fn admit_frame(&self, binding: &FrameBinding, output_id: u64) -> bool {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        let now = ledger.now();
        let (access, changed) = ledger.guard_form(now, binding.handle);
        let view_generation = ledger.view_generation;
        let admitted = if access == FormAccess::Open {
            ledger
                .form
                .as_mut()
                .filter(|form| form.handle == binding.handle && !form.closed)
                .is_some_and(|form| {
                    let current = view_generation == binding.view_generation
                        && form.view_generation == binding.view_generation
                        && form.seat_generation == binding.seat_generation
                        && form.deadline == binding.deadline
                        && form.attempt == binding.attempt
                        && form.candidate == binding.candidate;
                    if !current {
                        return false;
                    }
                    form.delivered_outputs.insert(output_id)
                })
        } else {
            false
        };
        drop(ledger);
        if changed {
            self.shared.changed.notify_all();
        }
        admitted
    }

    #[cfg(test)]
    pub(crate) fn register_owner(&self) -> u64 {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        ledger.next_owner += 1;
        ledger.next_owner
    }

    pub(crate) fn begin_attempt(
        &self,
        owner_token: u64,
        spec: AttemptSpec,
    ) -> Option<AttemptHandle> {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        let now = ledger.now();
        let (access, _) = ledger.guard_form(now, spec.form_handle);
        if access != FormAccess::Open {
            return None;
        }
        let mut deadline = spec.submitted_at + spec.initial_timeout;
        if let Some(candidate) = spec
            .submitted_at
            .checked_add(spec.initial_config.login_accept_timeout)
        {
            deadline = deadline.min(candidate);
        }
        ledger.next_id += 1;
        let id = ledger.next_id;
        let nonce = id
            .wrapping_mul(6364136223846793005)
            .wrapping_add(0x51a7_0000_0000_0001)
            ^ self.seat_id.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let handle = AttemptHandle { id, nonce };
        let record = AttemptRecord {
            handle,
            seat_id: self.seat_id,
            owner_token,
            owner_present: true,
            state: AttemptState::Active,
            disposition: None,
            submitted_at: spec.submitted_at,
            deadline,
            view_generation: spec.view_generation,
            purpose: spec.purpose,
            form_challenge: spec.form_challenge,
            form_attempt_id: spec.form_attempt_id,
            form_handle: spec.form_handle,
            seat_generation: spec.seat_generation,
            config: Some(spec.initial_config),
            authority_binding: None,
            accepted: false,
            request: None,
            binding: None,
            worker_active: false,
            withdraw_job: None,
            revoke: None,
            leases: Vec::new(),
        };
        ledger.attempts.insert(handle.id, record);
        let frozen_account = ledger
            .form
            .as_ref()
            .filter(|form| form.handle == spec.form_handle)
            .map(|form| form.view.account().to_string())
            .unwrap_or_default();
        let frozen_version = ledger
            .form
            .as_ref()
            .filter(|form| form.handle == spec.form_handle)
            .map(|form| form.credential_version)
            .unwrap_or(0);
        if let Some(form) = ledger
            .form
            .as_mut()
            .filter(|form| form.handle == spec.form_handle)
        {
            form.attempt = Some(handle);
            form.deadline = Some(deadline);
            form.seat_generation = spec.seat_generation;
            form.frozen = Some(FrozenSubmission {
                attempt: handle,
                deadline,
                credential_version: frozen_version,
                account: frozen_account,
                consumed: false,
            });
            form.invalidate_candidates();
        }
        let (access, changed) = ledger.guard_form(now, spec.form_handle);
        let created = if changed || access != FormAccess::Open {
            None
        } else {
            Some(handle)
        };
        drop(ledger);
        self.shared.changed.notify_all();
        created
    }

    pub(crate) fn snapshot(&self, handle: AttemptHandle) -> Option<AttemptSnapshot> {
        self.shared
            .ledger
            .lock()
            .expect("revocation ledger")
            .attempt(handle)
            .map(AttemptRecord::snapshot)
    }

    #[cfg(test)]
    pub(crate) fn state(&self, handle: AttemptHandle) -> Option<AttemptState> {
        self.shared
            .ledger
            .lock()
            .expect("revocation ledger")
            .attempt(handle)
            .map(|record| record.state)
    }

    pub(crate) fn disposition(&self, handle: AttemptHandle) -> Option<Disposition> {
        self.shared
            .ledger
            .lock()
            .expect("revocation ledger")
            .attempt(handle)
            .and_then(|record| record.disposition)
    }

    #[cfg(test)]
    pub(crate) fn is_revoked(&self, handle: AttemptHandle) -> bool {
        matches!(
            self.state(handle),
            Some(AttemptState::Revoked | AttemptState::Settling | AttemptState::Settled)
        )
    }

    pub(crate) fn is_open(&self, handle: AttemptHandle) -> bool {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        let now = ledger.now();
        let Some((access, changed)) = ledger.guard_attempt(now, handle) else {
            return false;
        };
        let open = access == FormAccess::Open
            && ledger
                .attempt(handle)
                .is_some_and(|record| record.state == AttemptState::Active);
        drop(ledger);
        if changed {
            self.shared.changed.notify_all();
        }
        open
    }

    pub(crate) fn is_live(&self, handle: AttemptHandle) -> bool {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        let now = ledger.now();
        let Some((access, changed)) = ledger.guard_attempt(now, handle) else {
            return false;
        };
        let live = access == FormAccess::Open
            && ledger
                .attempt(handle)
                .is_some_and(|record| record.live() && record.disposition.is_none());
        drop(ledger);
        if changed {
            self.shared.changed.notify_all();
        }
        live
    }

    pub(crate) fn deadline(&self, handle: AttemptHandle) -> Option<Instant> {
        self.shared
            .ledger
            .lock()
            .expect("revocation ledger")
            .attempt(handle)
            .map(|record| record.deadline)
    }

    /// Expire one attempt at its original deadline on the caller's path. This
    /// only touches the ledger and clock; it never acquires a dependency lock.
    pub(crate) fn expire_if_due(&self, handle: AttemptHandle) -> bool {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        let now = ledger.now();
        let changed = ledger
            .guard_attempt(now, handle)
            .is_some_and(|(_, changed)| changed);
        drop(ledger);
        if changed {
            self.shared.changed.notify_all();
        }
        changed
    }

    /// Capture the Seat generation this attempt was accepted against. Once set
    /// it is fixed for the lifetime of the attempt.
    pub(crate) fn attach_seat_generation(&self, handle: AttemptHandle, generation: u32) -> bool {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        let Some(record) = ledger.attempt_mut(handle) else {
            return false;
        };
        if !record.live() || record.disposition.is_some() {
            return false;
        }
        if record.seat_generation.is_none() {
            record.seat_generation = Some(generation);
        }
        let matched = record.seat_generation == Some(generation);
        let form_handle = record.form_handle;
        if matched {
            if let Some(form) = ledger
                .form
                .as_mut()
                .filter(|form| form.handle == form_handle)
            {
                if form.seat_generation.is_none() {
                    form.seat_generation = Some(generation);
                    form.invalidate_candidates();
                }
            }
        }
        matched
    }

    /// Bind the readback configuration to the attempt. A later readback may
    /// only shorten the original deadline; it can never move it outward.
    pub(crate) fn establish_config(
        &self,
        handle: AttemptHandle,
        config: SubmissionConfig,
    ) -> Option<Instant> {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        let now = ledger.now();
        let (access, changed) = ledger.guard_attempt(now, handle)?;
        if access != FormAccess::Open {
            drop(ledger);
            if changed {
                self.shared.changed.notify_all();
            }
            return None;
        }
        let record = ledger.attempt_mut(handle)?;
        if !record.live() || record.disposition.is_some() {
            return None;
        }
        let mut deadline = record.deadline;
        if let Some(candidate) = record.submitted_at.checked_add(config.login_accept_timeout) {
            deadline = deadline.min(candidate);
        }
        record.config = Some(config);
        if deadline < record.deadline {
            record.deadline = deadline;
        }
        let form_handle = record.form_handle;
        let deadline = record.deadline;
        if let Some(form) = ledger
            .form
            .as_mut()
            .filter(|form| form.handle == form_handle)
        {
            form.deadline = Some(deadline);
            if let Some(frozen) = form.frozen.as_mut() {
                if frozen.attempt == handle {
                    frozen.deadline = deadline;
                }
            }
            form.invalidate_candidates();
        }
        let (access, shortened) = ledger.guard_form(now, form_handle);
        let result = if access == FormAccess::Open {
            Some(deadline)
        } else {
            None
        };
        drop(ledger);
        if changed || shortened {
            self.shared.changed.notify_all();
        }
        result
    }

    /// Mark an attempt as having passed the independent acceptance task. The
    /// Seat generation and bound configuration must already be established.
    pub(crate) fn mark_accepted(&self, handle: AttemptHandle) -> bool {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        let now = ledger.now();
        let Some((access, changed)) = ledger.guard_attempt(now, handle) else {
            return false;
        };
        let accepted = access == FormAccess::Open
            && ledger.attempt_mut(handle).is_some_and(|record| {
                if !record.live()
                    || record.disposition.is_some()
                    || record.seat_generation.is_none()
                    || record.config.is_none()
                {
                    return false;
                }
                record.accepted = true;
                true
            });
        drop(ledger);
        if changed {
            self.shared.changed.notify_all();
        }
        accepted
    }

    /// Bind the attempt's C-71-B1 authority fields so every later challenge,
    /// secret and result handoff reuses the same binding.
    pub(crate) fn attach_authority_binding(
        &self,
        handle: AttemptHandle,
        binding: AuthorityBinding,
    ) -> bool {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        let Some(record) = ledger.attempt_mut(handle) else {
            return false;
        };
        if !record.live() || record.disposition.is_some() {
            return false;
        }
        record.authority_binding = Some(binding);
        true
    }

    pub(crate) fn authority_binding(&self, handle: AttemptHandle) -> Option<AuthorityBinding> {
        self.shared
            .ledger
            .lock()
            .expect("revocation ledger")
            .attempt(handle)
            .and_then(|record| record.authority_binding.clone())
    }

    /// The single linearized begin-authentication transaction. It is called
    /// with the Engine and JobRegistry guards already held (the caller acquires
    /// them outside the ledger in the established `engine -> jobs -> ledger`
    /// order). It validates the original Seat/View/form/attempt binding, the
    /// original deadline (rejecting at equality), the frozen submission
    /// snapshot and the Engine state, then issues the login challenge, consumes
    /// the frozen account/secret once and queues the PAM job in the same
    /// critical section. No `authority`/`FormView` method is called while the
    /// ledger lock is held, so the non-reentrant mutex cannot deadlock here.
    pub(crate) fn commit_begin_auth_transaction(
        &self,
        engine: &mut Engine,
        jobs: &mut JobRegistry,
        handle: AttemptHandle,
        binding: &SubmitAuthBinding,
    ) -> BeginAuthTransaction {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        let now = ledger.now();
        let Some((access, guard_changed)) = ledger.guard_attempt(now, handle) else {
            drop(ledger);
            return BeginAuthTransaction::Stale;
        };
        let Some(record) = ledger.attempt(handle) else {
            drop(ledger);
            return BeginAuthTransaction::Stale;
        };
        let snapshot = TransactionSnapshot {
            live: record.live(),
            disposition: record.disposition,
            accepted: record.accepted,
            state: record.state,
            seat_id: record.seat_id,
            seat_generation: record.seat_generation,
            view_generation: record.view_generation,
            purpose: record.purpose,
            form_challenge: record.form_challenge,
            form_attempt_id: record.form_attempt_id,
            deadline: record.deadline,
            config: record.config.clone(),
            form_handle: record.form_handle,
        };
        if !snapshot.live || snapshot.disposition.is_some() || access != FormAccess::Open {
            let expired =
                access == FormAccess::Closed || snapshot.disposition == Some(Disposition::Expired);
            ledger.revoke_live_attempt(
                handle,
                if expired {
                    Disposition::Expired
                } else {
                    Disposition::Stale
                },
            );
            drop(ledger);
            if guard_changed {
                self.shared.changed.notify_all();
            }
            return if expired {
                BeginAuthTransaction::Expired
            } else {
                BeginAuthTransaction::Stale
            };
        }
        if now >= binding.deadline {
            ledger.revoke_live_attempt(handle, Disposition::Expired);
            drop(ledger);
            self.shared.changed.notify_all();
            return BeginAuthTransaction::Expired;
        }
        let unlock = binding.purpose == GreeterPurpose::Unlock;
        let expected_state = if unlock {
            SeatState::Locked
        } else {
            SeatState::Greeter
        };
        let frozen = ledger
            .form
            .as_ref()
            .and_then(|form| form.frozen.as_ref())
            .filter(|frozen| frozen.attempt == handle)
            .cloned();
        let Some(frozen) = frozen else {
            ledger.revoke_live_attempt(handle, Disposition::Stale);
            drop(ledger);
            self.shared.changed.notify_all();
            return BeginAuthTransaction::Stale;
        };
        let identity_ok = snapshot.accepted
            && snapshot.state == AttemptState::Active
            && snapshot.seat_id == binding.seat.seat_id
            && snapshot.seat_generation == Some(binding.seat.seat_generation)
            && snapshot.view_generation == binding.view_generation
            && ledger.view_generation == binding.view_generation
            && snapshot.purpose == binding.purpose
            && snapshot.form_challenge == binding.form_challenge
            && snapshot.form_attempt_id == binding.attempt_id
            && snapshot.deadline == binding.deadline
            && snapshot.config.as_ref() == Some(&binding.config);
        let form_ok = ledger.form.as_ref().is_some_and(|form| {
            form.handle == snapshot.form_handle
                && !form.closed
                && form.attempt == Some(handle)
                && form.seat_generation == snapshot.seat_generation
                && form.deadline == Some(binding.deadline)
                && form.view.can_submit()
                && form.view.purpose() == binding.purpose
                && form.view.account() == frozen.account
                && form.view.attempt_id() == binding.attempt_id
                && form.view.challenge() == Some(binding.form_challenge)
                && frozen.credential_version == form.credential_version
                && frozen.account == binding.account
                && frozen.deadline == binding.deadline
                && frozen.attempt == handle
                && !frozen.consumed
        });
        let engine_ok = engine.seat_id() == binding.seat.seat_id
            && engine.system().lifecycle().seat_generation() == binding.seat.seat_generation
            && !engine.system().lifecycle().effects_sealed()
            && engine.system().state() == expected_state
            && engine.system().trusted_challenge()
                == Some((binding.form_challenge.id, binding.form_challenge.generation));
        if !identity_ok || !form_ok || !engine_ok {
            ledger.revoke_live_attempt(handle, Disposition::Stale);
            drop(ledger);
            self.shared.changed.notify_all();
            return BeginAuthTransaction::Stale;
        }
        #[cfg(test)]
        if let Some(hook) = ledger.before_commit_final_clock.clone() {
            hook();
        }
        // Final monotonic clock sample inside the ledger lock immediately
        // before the non-waiting in-memory commit. Reaching or exceeding the
        // original deadline terminates the attempt with zero challenge
        // issuance, zero secret handoff and zero PAM registration.
        let final_now = ledger.now();
        let (final_access, _) = ledger
            .guard_attempt(final_now, handle)
            .unwrap_or((FormAccess::NotCurrent, false));
        if final_access != FormAccess::Open || final_now >= binding.deadline {
            let expired = final_now >= binding.deadline
                || final_access == FormAccess::Closed
                || ledger
                    .attempt(handle)
                    .is_some_and(|record| record.disposition == Some(Disposition::Expired));
            ledger.revoke_live_attempt(
                handle,
                if expired {
                    Disposition::Expired
                } else {
                    Disposition::Stale
                },
            );
            drop(ledger);
            self.shared.changed.notify_all();
            return if expired {
                BeginAuthTransaction::Expired
            } else {
                BeginAuthTransaction::Stale
            };
        }
        // All preconditions, engine state, form writability and frozen account
        // equality were verified above under the combined `engine -> jobs ->
        // ledger` lock before sampling `final_now`. Commit in memory without
        // waiting or relying on post-issuance rollback.
        let challenge = if unlock {
            binding.form_challenge
        } else {
            let (id, generation) = engine
                .begin_authentication()
                .expect("verified Greeter state must issue an authenticating challenge");
            GreeterChallenge { id, generation }
        };
        let submission = ledger
            .form
            .as_mut()
            .filter(|form| form.handle == snapshot.form_handle)
            .and_then(|form| form.view.submit(challenge))
            .expect("verified open submittable form must yield its frozen submission");
        debug_assert_eq!(submission.account, frozen.account);
        let request = AuthRequest {
            account: submission.account,
            secret: submission.secret,
            seat_id: binding.seat.seat_id,
            seat_generation: binding.seat.seat_generation,
            challenge_id: challenge.id,
            challenge_generation: challenge.generation,
            purpose: if unlock {
                AuthPurpose::Unlock
            } else {
                AuthPurpose::Login
            },
            pam_service: binding.config.pam_service.clone(),
            view_generation: binding.view_generation,
            attempt_id: binding.attempt_id,
            config_generation: binding.config.generation.clone(),
        };
        if let Some(form) = ledger
            .form
            .as_mut()
            .filter(|form| form.handle == snapshot.form_handle)
        {
            if let Some(frozen) = form.frozen.as_mut() {
                frozen.consumed = true;
            }
        }
        if let Some(record) = ledger.attempt_mut(handle) {
            record.request = Some(request);
        }
        let gens = gens_locked(engine);
        let job_id = jobs.queue_auth(PamJob {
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
            deadline: binding.deadline,
        });
        let job = jobs.get(job_id).and_then(|job| job.auth.clone());
        drop(ledger);
        self.shared.changed.notify_all();
        match job {
            Some(job) => BeginAuthTransaction::Started { job },
            None => BeginAuthTransaction::Stale,
        }
    }

    #[cfg(test)]
    pub(crate) fn store_request(&self, handle: AttemptHandle, request: AuthRequest) -> bool {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        let now = ledger.now();
        let Some((access, changed)) = ledger.guard_attempt(now, handle) else {
            return false;
        };
        let stored = access == FormAccess::Open
            && ledger.attempt_mut(handle).is_some_and(|record| {
                if record.state != AttemptState::Active || record.disposition.is_some() {
                    return false;
                }
                record.request = Some(request);
                true
            });
        drop(ledger);
        if changed {
            self.shared.changed.notify_all();
        }
        stored
    }

    /// Atomically compete with the deadline context for the one PAM entry
    /// permission. Only an `Active` attempt before its original deadline whose
    /// full Seat/View/config binding matches can move to `Starting` and
    /// receive the revocable request.
    pub(crate) fn claim_pam(
        &self,
        handle: AttemptHandle,
        binding: &PamBinding,
    ) -> Option<AuthRequest> {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        let now = ledger.now();
        let (access, changed) = ledger.guard_attempt(now, handle)?;
        let form_account = ledger.frozen_account_for(handle);
        let binding_ok = match ledger.attempt(handle) {
            Some(record) => {
                access == FormAccess::Open
                    && record.state == AttemptState::Active
                    && record.disposition.is_none()
                    && record.accepted
                    && binding.deadline == record.deadline
                    && binding.seat.seat_id == record.seat_id
                    && record.seat_generation == Some(binding.seat.seat_generation)
                    && binding.view_generation == record.view_generation
                    && binding.purpose == record.purpose
                    && binding.form_challenge == record.form_challenge
                    && binding.attempt_id == record.form_attempt_id
                    && form_account.as_deref() == Some(binding.account.as_str())
                    && record.config.as_ref() == Some(&binding.config)
                    && record.authority_binding.as_ref() == binding.authority_binding.as_ref()
                    && record.request.is_some()
            }
            None => false,
        };
        let outcome = if binding_ok {
            let record = ledger.attempt_mut(handle).expect("attempt record");
            record.state = AttemptState::Starting;
            record.request.take()
        } else {
            let expired = access == FormAccess::Closed
                || ledger
                    .attempt(handle)
                    .is_some_and(|record| record.disposition == Some(Disposition::Expired));
            ledger.terminate_attempt_locked(
                handle,
                if expired {
                    Disposition::Expired
                } else {
                    Disposition::Stale
                },
            );
            None
        };
        drop(ledger);
        if changed || outcome.is_none() {
            self.shared.changed.notify_all();
        }
        outcome
    }

    /// A positive result may only be applied while the attempt is `Starting`
    /// before its original deadline. Cancellation or expiry wins over a late
    /// success.
    pub(crate) fn result_current(&self, handle: AttemptHandle, now: Instant) -> bool {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        let Some((access, changed)) = ledger.guard_attempt(now, handle) else {
            return false;
        };
        let current = access == FormAccess::Open
            && ledger.attempt(handle).is_some_and(|record| {
                record.state == AttemptState::Starting && record.disposition.is_none()
            });
        drop(ledger);
        if changed {
            self.shared.changed.notify_all();
        }
        current
    }

    /// A complete negative result may finish its Engine/challenge cleanup
    /// after the attempt has recorded a terminal Denied/Unavailable
    /// disposition; no other disposition can be applied later.
    pub(crate) fn negative_result_current(
        &self,
        handle: AttemptHandle,
        binding: &AuthResultBinding,
    ) -> bool {
        let ledger = self.shared.ledger.lock().expect("revocation ledger");
        ledger.attempt(handle).is_some_and(|record| {
            matches!(
                record.disposition,
                Some(Disposition::Denied | Disposition::Unavailable)
            ) && record.binding == Some(*binding)
        })
    }

    pub(crate) fn record_binding(&self, handle: AttemptHandle, binding: AuthResultBinding) -> bool {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        let Some(record) = ledger.attempt_mut(handle) else {
            return false;
        };
        if !record.live() || record.disposition.is_some() {
            return false;
        }
        record.binding = Some(binding);
        record.withdraw_job = Some(binding.job_id);
        record.revoke = Some(binding);
        record.worker_active = true;
        true
    }

    /// The Starter worker finished its attempt (either start failed or a result
    /// was produced). The ledger keeps the record for owner-side settlement.
    pub(crate) fn worker_finished(&self, handle: AttemptHandle) {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        if let Some(record) = ledger.attempt_mut(handle) {
            record.worker_active = false;
        }
        drop(ledger);
        self.shared.changed.notify_all();
    }

    /// Record a terminal disposition and make the attempt unreachable without
    /// taking any dependency lock. Returns true when the outcome changed from
    /// live to revoked.
    pub(crate) fn revoke(&self, handle: AttemptHandle, disposition: Disposition) -> bool {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        let changed = ledger.terminate_attempt_locked(handle, disposition);
        drop(ledger);
        if changed {
            self.shared.changed.notify_all();
        }
        changed
    }

    pub(crate) fn clear_withdraw(&self, handle: AttemptHandle) {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        if let Some(record) = ledger.attempt_mut(handle) {
            record.withdraw_job = None;
        }
    }

    pub(crate) fn clear_revoke(&self, handle: AttemptHandle) {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        if let Some(record) = ledger.attempt_mut(handle) {
            record.revoke = None;
        }
    }

    /// After the Engine challenge and job have been disposed of for a
    /// terminal negative result, clear both pending cleanup markers.
    pub(crate) fn clear_disposal(&self, handle: AttemptHandle) {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        if let Some(record) = ledger.attempt_mut(handle) {
            record.withdraw_job = None;
            record.revoke = None;
        }
    }

    /// True when at least one traced PAM resource for this attempt is still
    /// open. A settlement may not publish a fillable form before this is false.
    pub(crate) fn attempt_resources_open(&self, handle: AttemptHandle) -> bool {
        let ledger = self.shared.ledger.lock().expect("revocation ledger");
        ledger.any_resource_open_for(handle)
    }

    pub(crate) fn mark_settling(&self, handle: AttemptHandle) {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        if let Some(record) = ledger.attempt_mut(handle) {
            if matches!(
                record.state,
                AttemptState::Revoked | AttemptState::Starting | AttemptState::Active
            ) {
                record.state = AttemptState::Settling;
            }
        }
        let form_handle = ledger.attempt(handle).map(|record| record.form_handle);
        if let Some(form) = ledger
            .form
            .as_mut()
            .filter(|form| Some(form.handle) == form_handle && !form.closed)
        {
            // A settlement that follows a closed form must not keep a frozen
            // credential alive: keep the form sealed while the frozen binding
            // still exists.
            form.close(FormClose::Unavailable);
        }
        ledger.mark_revoked_resources_blocking();
        drop(ledger);
        self.shared.changed.notify_all();
    }

    pub(crate) fn mark_settled(&self, handle: AttemptHandle) {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        if let Some(record) = ledger.attempt_mut(handle) {
            record.state = AttemptState::Settled;
            record.clear_sensitive();
            record.withdraw_job = None;
            record.revoke = None;
        }
        let form_handle = ledger.attempt(handle).map(|record| record.form_handle);
        if let Some(form) = ledger
            .form
            .as_mut()
            .filter(|form| Some(form.handle) == form_handle && !form.closed)
        {
            if form.view.phase() == GreeterPhase::Preparing {
                form.closed = true;
                form.deadline = None;
                form.attempt = None;
                form.seat_generation = None;
                form.frozen = None;
                form.invalidate_candidates();
            } else {
                form.close(FormClose::Unavailable);
            }
        }
        drop(ledger);
        self.shared.changed.notify_all();
    }

    /// Observe one worker resource. A resource linked to a live attempt is not
    /// a publication blocker yet; once the attempt is revoked or settled the
    /// ledger marks it blocking so the form cannot reopen before close.
    pub(crate) fn track_resource(
        &self,
        attempt: Option<AttemptHandle>,
        blocking: bool,
        observer: SessionLeaseObserver,
    ) {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        ledger.next_resource += 1;
        let id = ledger.next_resource;
        let mut blocking = blocking;
        if let Some(handle) = attempt {
            if ledger
                .attempt(handle)
                .is_none_or(|record| !record.live() || record.disposition.is_some())
            {
                blocking = true;
            }
        }
        ledger.resources.insert(
            id,
            ResourceObserver {
                attempt,
                blocking,
                observer,
            },
        );
        if let Some(handle) = attempt {
            if let Some(record) = ledger.attempt_mut(handle) {
                record.leases.push(id);
            }
        }
        drop(ledger);
        self.shared.changed.notify_all();
    }

    /// Track a lease that has been handed to cleanup and must finish closing
    /// before a fillable form may be published.
    pub(crate) fn track_blocking_resource(&self, observer: SessionLeaseObserver) {
        self.track_resource(None, true, observer);
    }

    pub(crate) fn has_pending_close(&self) -> bool {
        let ledger = self.shared.ledger.lock().expect("revocation ledger");
        ledger
            .resources
            .values()
            .any(|resource| resource.blocking && !resource.observer.is_closed())
    }

    pub(crate) fn has_unsettled_work_except(&self, except: Option<AttemptHandle>) -> bool {
        let ledger = self.shared.ledger.lock().expect("revocation ledger");
        ledger.has_unsettled_locked(except)
    }

    /// Detach the current display manager without clearing the ledger. Live
    /// attempts are revoked and every observed lease is asked to close; the
    /// records remain for a replacement to adopt and settle.
    pub(crate) fn detach_owner(&self, owner_token: u64) {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        if ledger.current_owner == Some(owner_token) {
            ledger.current_owner = None;
        }
        let owned_attempts: std::collections::HashSet<AttemptHandle> = ledger
            .attempts
            .values_mut()
            .filter(|record| record.seat_id == self.seat_id && record.owner_token == owner_token)
            .map(|record| {
                record.owner_present = false;
                record.handle
            })
            .collect();
        for handle in &owned_attempts {
            ledger.terminate_attempt_locked(*handle, Disposition::Suppress);
        }
        for resource in ledger.resources.values_mut() {
            if resource
                .attempt
                .is_some_and(|handle| owned_attempts.contains(&handle))
            {
                resource.blocking = true;
                resource.observer.release();
            }
        }
        drop(ledger);
        self.shared.changed.notify_all();
    }

    /// Drop records and closed resource observations that no longer block
    /// anything.
    pub(crate) fn reap(&self) {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        let closed: Vec<u64> = ledger
            .resources
            .iter()
            .filter(|(_, resource)| resource.observer.is_closed())
            .map(|(id, _)| *id)
            .collect();
        for id in closed {
            ledger.resources.remove(&id);
        }
        let live_lease_ids: std::collections::HashSet<u64> =
            ledger.resources.keys().copied().collect();
        for record in ledger.attempts.values_mut() {
            record.leases.retain(|id| live_lease_ids.contains(id));
        }
        ledger.attempts.retain(|_, record| {
            !(record.seat_id == self.seat_id
                && record.state == AttemptState::Settled
                && record.leases.is_empty())
        });
    }

    pub(crate) fn clear_settled_attempt(&self, handle: AttemptHandle) {
        let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
        if ledger
            .attempt(handle)
            .is_some_and(|record| record.state == AttemptState::Settled)
        {
            ledger.attempts.remove(&handle.id);
        }
    }
}

impl Drop for RevocationAuthority {
    fn drop(&mut self) {
        {
            let mut ledger = self.shared.ledger.lock().expect("revocation ledger");
            ledger.stopped = true;
            for resource in ledger.resources.values() {
                resource.observer.release();
            }
        }
        self.shared.changed.notify_all();
        if let Some(handle) = self.deadline.take() {
            let _ = handle.join();
        }
    }
}

fn deadline_loop(weak: Weak<Shared>) {
    loop {
        let Some(shared) = weak.upgrade() else {
            break;
        };
        let mut ledger = shared.ledger.lock().expect("revocation ledger");
        if ledger.stopped {
            break;
        }
        let now = ledger.now();
        if ledger.expire_due(now) {
            drop(ledger);
            shared.changed.notify_all();
            continue;
        }
        let wait = match ledger.next_deadline() {
            Some(deadline) if deadline > now => (deadline - now).min(Duration::from_millis(2)),
            Some(_) => Duration::from_millis(1),
            None => Duration::from_millis(20),
        };
        let _ = shared.changed.wait_timeout(ledger, wait);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> SubmissionConfig {
        SubmissionConfig {
            generation: "deployment".to_string(),
            login_accept_timeout: Duration::from_secs(30),
            pam_service: "seatloom".to_string(),
            fixed_entry: "/usr/libexec/seatloom-session".to_string(),
            user_session_entry: "/usr/libexec/seatloom-session".to_string(),
        }
    }

    fn open_attempt(authority: &Arc<RevocationAuthority>) -> (FormView, AttemptHandle) {
        let handle = authority.open_form(false, false);
        let mut view = FormView::new(authority.clone(), handle);
        let challenge = GreeterChallenge {
            id: 1,
            generation: 1,
        };
        view.set_challenge(Some(challenge));
        view.set_account("alice");
        assert!(view.advance_to_secret());
        for character in "hunter2".chars() {
            assert!(view.type_char(character));
        }
        assert!(view.can_submit());
        let owner = authority.register_owner();
        let spec = AttemptSpec {
            seat_generation: Some(1),
            view_generation: authority.view_generation(),
            purpose: GreeterPurpose::Login,
            form_challenge: challenge,
            form_attempt_id: view.attempt_id(),
            form_handle: handle,
            submitted_at: authority.now(),
            initial_timeout: Duration::from_secs(30),
            initial_config: test_config(),
        };
        let attempt = authority
            .begin_attempt(owner, spec)
            .expect("attempt begins");
        (view, attempt)
    }

    fn request_for(view: &FormView) -> AuthRequest {
        let challenge = view.challenge().expect("challenge");
        AuthRequest {
            account: view.account(),
            secret: seatloom_core::Secret::from_bytes(b"hunter2".to_vec()),
            seat_id: 1,
            seat_generation: 1,
            challenge_id: challenge.id,
            challenge_generation: challenge.generation,
            purpose: AuthPurpose::Login,
            pam_service: "seatloom".to_string(),
            view_generation: 0,
            attempt_id: view.attempt_id(),
            config_generation: "deployment".to_string(),
        }
    }

    #[test]
    fn termination_primitive_seals_form_credentials_and_frozen_state_for_every_disposition() {
        for disposition in [
            Disposition::Expired,
            Disposition::Cancelled,
            Disposition::Rejected,
            Disposition::Stale,
            Disposition::Denied,
            Disposition::Unavailable,
            Disposition::Suppress,
        ] {
            let authority = RevocationAuthority::for_seat(1);
            let (mut view, attempt) = open_attempt(&authority);
            let handle = view.handle();
            assert_eq!(view.account(), "alice");
            assert_eq!(view.secret_len(), 7);
            assert!(view.can_submit());
            assert_eq!(authority.frozen_account(attempt), Some("alice".to_string()));
            let request = request_for(&view);
            assert!(authority.store_request(attempt, request));

            assert!(
                authority.revoke(attempt, disposition),
                "{disposition:?} must terminate a live attempt"
            );
            assert_eq!(authority.state(attempt), Some(AttemptState::Revoked));
            assert_eq!(authority.disposition(attempt), Some(disposition));

            // The retained handle addresses the sealed form record and reads
            // empty; no write path can unfreeze or rewrite it.
            assert_eq!(view.account(), "", "{disposition:?}");
            assert_eq!(view.secret_len(), 0, "{disposition:?}");
            assert_eq!(view.challenge(), None, "{disposition:?}");
            assert!(!view.can_submit(), "{disposition:?}");
            assert!(!view.type_char('x'), "{disposition:?}");
            assert!(!view.backspace(), "{disposition:?}");
            view.set_account("bob");
            assert_eq!(view.account(), "", "{disposition:?}");
            assert!(
                authority.frozen_account(attempt).is_none(),
                "{disposition:?}"
            );

            {
                let ledger = authority.shared.ledger.lock().expect("ledger");
                let record = ledger.attempt(attempt).expect("attempt record");
                assert!(record.request.is_none(), "{disposition:?}");
                let form = ledger.form.as_ref().expect("form record");
                assert_eq!(form.handle, handle);
                assert!(form.closed, "{disposition:?}");
                assert!(form.frozen.is_none(), "{disposition:?}");
                assert!(form.view.challenge().is_none(), "{disposition:?}");
            }

            // No new generation may reopen while the terminated attempt is
            // still unsettled, and the old handle never follows a new one.
            let mut stale = view.clone();
            assert!(!stale.reopen(None), "{disposition:?}");
            authority.mark_settling(attempt);
            authority.mark_settled(attempt);
            authority.clear_settled_attempt(attempt);
            authority.reap();
            assert!(stale.reopen(None), "{disposition:?}");
            assert_ne!(stale.handle(), handle);
            let retained = view.clone();
            assert_eq!(retained.account(), "");
            assert_eq!(retained.secret_len(), 0);
            assert_eq!(retained.challenge(), None);
            assert!(!retained.can_submit());
        }
    }

    #[test]
    fn frame_admission_slot_is_per_output_once_and_invalidated_by_mutation_or_termination() {
        let authority = RevocationAuthority::for_seat(1);
        let (mut view, attempt) = open_attempt(&authority);
        let extracted = view.extract();
        assert!(extracted.is_fillable());
        let binding = *extracted.binding();

        assert!(view.admit_frame(&binding, 1));
        assert!(!view.admit_frame(&binding, 1));
        assert!(view.admit_frame(&binding, 2));
        assert!(!view.admit_frame(&binding, 2));

        // A new extraction replaces the candidate, so the old binding is
        // rejected for every output.
        let refreshed = view.extract();
        assert!(!view.admit_frame(&binding, 3));
        let refreshed_binding = *refreshed.binding();
        assert!(view.admit_frame(&refreshed_binding, 3));

        // Any form mutation invalidates the in-flight candidate.
        assert!(view.tab(true));
        assert!(!view.admit_frame(&refreshed_binding, 3));
        assert!(!view.admit_frame(&refreshed_binding, 4));

        // Termination seals the form and rejects every outstanding candidate.
        let after_mutation = view.extract();
        let binding_after_mutation = *after_mutation.binding();
        assert!(authority.revoke(attempt, Disposition::Rejected));
        assert!(!view.admit_frame(&binding_after_mutation, 5));
    }

    #[test]
    fn reopen_refuses_live_frozen_writable_form_and_clears_on_settlement_only() {
        let authority = RevocationAuthority::for_seat(1);
        let (mut view, attempt) = open_attempt(&authority);
        let original_handle = view.handle();
        // Frozen while still open and writable: neither no-exception nor the
        // submitting attempt may reopen/unfreeze it.
        assert!(!view.reopen(None));
        assert!(!view.reopen(Some(attempt)));
        assert_eq!(view.account(), "alice");
        assert_eq!(view.secret_len(), 7);

        // Termination clears frozen and seals the old generation; once
        // settled, reopening issues a fresh handle.
        assert!(authority.revoke(attempt, Disposition::Rejected));
        assert_eq!(authority.frozen_account(attempt), None);
        assert!(!view.reopen(None));
        authority.mark_settling(attempt);
        authority.mark_settled(attempt);
        authority.clear_settled_attempt(attempt);
        authority.reap();
        assert!(view.reopen(None));
        assert_ne!(view.handle(), original_handle);
        assert_eq!(view.handle(), {
            let ledger = authority.shared.ledger.lock().expect("ledger");
            ledger.form.as_ref().expect("form").handle
        });

        // mark_settled on a Preparing form clears the frozen submission and
        // leaves no writable frozen form behind.
        let authority = RevocationAuthority::for_seat(1);
        let (mut view, attempt) = open_attempt(&authority);
        let challenge = view.challenge().expect("challenge");
        let submission = {
            let mut ledger = authority.shared.ledger.lock().expect("ledger");
            let form = ledger.form.as_mut().expect("form");
            let submission = form.view.submit(challenge).expect("submission");
            if let Some(frozen) = form.frozen.as_mut() {
                frozen.consumed = true;
            }
            submission
        };
        // Even after submission consumed the frozen secret, reopen refuses
        // until settlement clears the frozen binding.
        assert!(!view.reopen(Some(attempt)));
        assert!(view.complete_success(submission.attempt_id));
        view.set_preparing();
        authority.mark_settled(attempt);
        {
            let ledger = authority.shared.ledger.lock().expect("ledger");
            let form = ledger.form.as_ref().expect("form");
            assert!(form.frozen.is_none());
            assert!(form.closed);
        }
        assert!(view.reopen(None));
    }
}

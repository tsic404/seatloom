//! Built-in Greeter form: two-step account/password focus and trusted-surface
//! pixels.
//!
//! The form owns only transient Seat state. It never authenticates, starts a
//! session or reports a desktop as ready; those facts belong to the login
//! authority, PAM and the lifecycle state machine. A secret moves out of the
//! form exactly once per attempt and is zeroized on cancellation or rejection.
//!
//! The form follows C-73/C-73-A: an account step (selector, account field,
//! Next, Cancel, rescue) and a password step (selector, password field, Sign
//! in, Cancel, rescue). A single confirmed account on first open is the only
//! case that shows both fields at once. ADR-019 keeps the form free of system
//! trust labels, seat and host names, and screen-role annotations. ADR-021
//! option A has no pre-login availability precheck: the form opens on a
//! proven trusted surface and reports dependency failure only after submit.

use std::fmt;

use crate::auth::{AuthPurpose, Secret};
use crate::render::{OwnedSurface, FORMAT_XRGB8888};

pub const MIN_WIDTH: u32 = 360;
pub const MIN_FULL_ACTION_HEIGHT: u32 = 140;
pub const MIN_STATUS_HEIGHT: u32 = 139;
pub const MIN_SAFE_BOTTOM: u32 = 44;
const MAX_ACCOUNT: usize = 64;
const MAX_SECRET: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GreeterPhase {
    Ready,
    Authenticating,
    Preparing,
    Failed,
    Cancelled,
    Unavailable,
    InsufficientViewport,
}

/// Generic submission error shown inside a fillable empty Greeter form.
/// A trusted-path loss uses [`GreeterPhase::Unavailable`] instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GreeterNotice {
    None,
    LoginUnavailable,
}

impl GreeterPhase {
    pub fn label(self) -> &'static str {
        match self {
            GreeterPhase::Ready => "ready",
            GreeterPhase::Authenticating => "authenticating",
            GreeterPhase::Preparing => "preparing",
            GreeterPhase::Failed => "failed",
            GreeterPhase::Cancelled => "cancelled",
            GreeterPhase::Unavailable => "unavailable",
            GreeterPhase::InsufficientViewport => "insufficient_viewport",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GreeterPurpose {
    Login,
    Unlock,
}

/// The two entry steps of the login form. A form is always in exactly one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GreeterStep {
    Account,
    Secret,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GreeterFocus {
    Selector,
    Account,
    Secret,
    Next,
    SignIn,
    Cancel,
    Rescue,
    OskToggle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GreeterAction {
    Submit,
    Cancel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GreeterChallenge {
    pub id: u64,
    pub generation: u32,
}

/// A confirmed, displayable account projection supplied by the login
/// authority. The opaque reference binds the entry to the current Seat and
/// projection generation and is never shown or interpreted as a credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountCandidate {
    pub display_name: String,
    pub opaque_ref: String,
}

/// Read-only host network fact owned by the system network authority. It is
/// never a login signal and never gates the form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkState {
    Connected,
    Disconnected,
    Unknown,
}

impl NetworkState {
    pub fn label(self) -> &'static str {
        match self {
            NetworkState::Connected => "CONNECTED",
            NetworkState::Disconnected => "DISCONNECTED",
            NetworkState::Unknown => "STATUS UNKNOWN",
        }
    }
}

/// Non-secret account avatar projection state. Only the current transient
/// selection may carry a real avatar; every other state shows the default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AvatarState {
    Default,
    Real,
}

pub struct GreeterSubmission {
    pub attempt_id: u64,
    pub account: String,
    pub secret: Secret,
    pub challenge: GreeterChallenge,
    pub purpose: AuthPurpose,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutMode {
    Wide,
    Narrow,
    TooSmall,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl Rect {
    fn contains(self, x: u32, y: u32) -> bool {
        x >= self.x
            && y >= self.y
            && x < self.x.saturating_add(self.width)
            && y < self.y.saturating_add(self.height)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GreeterLayout {
    pub mode: LayoutMode,
    pub header: Rect,
    pub card: Rect,
    pub status: Rect,
    pub network: Rect,
    pub selector: Option<Rect>,
    pub account: Rect,
    pub secret: Rect,
    pub next: Rect,
    pub sign_in: Rect,
    pub cancel: Rect,
    pub osk: Option<Rect>,
    pub rescue: Option<Rect>,
}

pub struct GreeterView {
    phase: GreeterPhase,
    notice: GreeterNotice,
    purpose: GreeterPurpose,
    step: GreeterStep,
    account: String,
    secret: Secret,
    account_candidates: Vec<AccountCandidate>,
    selected_ref: Option<String>,
    avatar: AvatarState,
    network: NetworkState,
    osk_available: bool,
    rescue_available: bool,
    focus: GreeterFocus,
    attempt_id: u64,
    challenge: Option<GreeterChallenge>,
    account_edited: bool,
    projection_generation: u64,
    single_account_eligible: bool,
    two_field_direct: bool,
    first_open_armed: bool,
    selector_cursor: usize,
}

impl fmt::Debug for GreeterView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GreeterView")
            .field("phase", &self.phase)
            .field("purpose", &self.purpose)
            .field("step", &self.step)
            .field("focus", &self.focus)
            .field("account_len", &self.account.len())
            .field("secret_len", &self.secret.len())
            .field("attempt_id", &self.attempt_id)
            .finish()
    }
}

impl GreeterView {
    pub fn new(rescue_available: bool, osk_available: bool) -> Self {
        GreeterView {
            phase: GreeterPhase::Ready,
            notice: GreeterNotice::None,
            purpose: GreeterPurpose::Login,
            step: GreeterStep::Account,
            account: String::new(),
            secret: Secret::new(),
            account_candidates: Vec::new(),
            selected_ref: None,
            avatar: AvatarState::Default,
            network: NetworkState::Unknown,
            osk_available,
            rescue_available,
            focus: GreeterFocus::Account,
            attempt_id: 0,
            challenge: None,
            account_edited: false,
            projection_generation: 0,
            single_account_eligible: false,
            two_field_direct: false,
            first_open_armed: false,
            selector_cursor: 0,
        }
    }

    pub fn phase(&self) -> GreeterPhase {
        self.phase
    }

    pub fn notice(&self) -> GreeterNotice {
        self.notice
    }

    pub fn step(&self) -> GreeterStep {
        self.step
    }

    pub fn purpose(&self) -> GreeterPurpose {
        self.purpose
    }

    pub fn set_purpose(&mut self, purpose: GreeterPurpose) {
        self.purpose = purpose;
    }

    /// Project the confirmed account history for this Seat. The selector is
    /// visible only with two or more candidates; zero or one never renders it.
    pub fn set_account_candidates(&mut self, candidates: Vec<AccountCandidate>) {
        self.account_candidates = candidates;
        if self.selector_cursor >= self.account_candidates.len() {
            self.selector_cursor = 0;
        }
        if self.selected_ref.is_some()
            && !self.account_candidates.iter().any(|candidate| {
                self.selected_ref.as_deref() == Some(candidate.opaque_ref.as_str())
            })
        {
            self.clear_selection();
        }
    }

    /// Replace the current projection generation. Any change withdraws the
    /// old selection, reference and avatar and returns to the empty account
    /// step without selecting anything.
    pub fn set_account_projection(
        &mut self,
        candidates: Vec<AccountCandidate>,
        single_account_eligible: bool,
        generation: u64,
    ) {
        let changed = generation != self.projection_generation;
        self.projection_generation = generation;
        self.single_account_eligible = single_account_eligible;
        self.account_candidates = candidates;
        if self.selector_cursor >= self.account_candidates.len() {
            self.selector_cursor = 0;
        }
        if changed {
            self.account.clear();
            self.secret.clear();
            self.clear_selection();
            self.account_edited = false;
            self.step = GreeterStep::Account;
            self.focus = GreeterFocus::Account;
            self.two_field_direct = false;
            self.first_open_armed = false;
            self.selector_cursor = 0;
            if matches!(
                self.phase,
                GreeterPhase::Ready | GreeterPhase::Failed | GreeterPhase::Cancelled
            ) {
                self.phase = GreeterPhase::Ready;
                self.notice = GreeterNotice::None;
            }
        } else if self.selected_ref.as_deref().is_some_and(|reference| {
            !self
                .account_candidates
                .iter()
                .any(|candidate| candidate.opaque_ref == reference)
        }) {
            self.clear_selection();
        }
    }

    pub fn projection_generation(&self) -> u64 {
        self.projection_generation
    }

    pub fn arm_first_open_exception(&mut self) {
        self.first_open_armed = true;
    }

    pub fn two_field_direct(&self) -> bool {
        self.two_field_direct
    }

    pub fn selector_cursor(&self) -> usize {
        self.selector_cursor
    }

    /// Move the selector highlight. Only an explicit activation selects an
    /// account; passing through the selector never does.
    pub fn selector_move(&mut self, delta: isize) -> bool {
        if !self.selector_visible() || self.focus != GreeterFocus::Selector {
            return false;
        }
        let length = self.account_candidates.len();
        if length == 0 {
            return false;
        }
        let next = if delta < 0 {
            (self.selector_cursor + length - 1) % length
        } else {
            (self.selector_cursor + 1) % length
        };
        if next == self.selector_cursor {
            return false;
        }
        self.selector_cursor = next;
        true
    }

    pub fn select_account_at(&mut self, index: usize) -> bool {
        let Some(candidate) = self.account_candidates.get(index) else {
            return false;
        };
        let opaque_ref = candidate.opaque_ref.clone();
        self.selector_cursor = index;
        self.select_account(&opaque_ref)
    }

    pub fn account_candidates(&self) -> &[AccountCandidate] {
        &self.account_candidates
    }

    pub fn selector_visible(&self) -> bool {
        self.account_candidates.len() >= 2
    }

    /// Activate a candidate. This establishes the transient selection and, in
    /// the password step, clears any entered secret; it never submits.
    pub fn select_account(&mut self, opaque_ref: &str) -> bool {
        if !self
            .account_candidates
            .iter()
            .any(|candidate| candidate.opaque_ref == opaque_ref)
        {
            return false;
        }
        self.selected_ref = Some(opaque_ref.to_string());
        self.avatar = AvatarState::Real;
        self.account_edited = false;
        if let Some(candidate) = self
            .account_candidates
            .iter()
            .find(|candidate| candidate.opaque_ref == opaque_ref)
        {
            self.account = candidate.display_name.chars().take(MAX_ACCOUNT).collect();
        }
        if self.step == GreeterStep::Secret {
            self.secret.clear();
            self.focus = GreeterFocus::Secret;
        }
        true
    }

    pub fn selected_account(&self) -> Option<&AccountCandidate> {
        self.selected_ref.as_deref().and_then(|reference| {
            self.account_candidates
                .iter()
                .find(|candidate| candidate.opaque_ref == reference)
        })
    }

    pub fn selected_ref(&self) -> Option<&str> {
        self.selected_ref.as_deref()
    }

    pub fn avatar(&self) -> AvatarState {
        self.avatar
    }

    fn clear_selection(&mut self) {
        self.selected_ref = None;
        self.avatar = AvatarState::Default;
    }

    pub fn set_network_state(&mut self, state: NetworkState) {
        self.network = state;
    }

    pub fn network_state(&self) -> NetworkState {
        self.network
    }

    pub fn set_osk_available(&mut self, available: bool) {
        self.osk_available = available;
    }

    pub fn osk_available(&self) -> bool {
        self.osk_available
    }

    /// Prefill the account for an unlock challenge and move focus to the
    /// credential field; the account cannot be changed while locked.
    pub fn set_unlock_identity(&mut self, account: &str) {
        self.account = account.chars().take(MAX_ACCOUNT).collect();
        self.step = GreeterStep::Secret;
        self.focus = GreeterFocus::Secret;
    }

    pub fn set_account(&mut self, account: &str) {
        self.account = account.chars().take(MAX_ACCOUNT).collect();
    }

    pub fn account(&self) -> &str {
        &self.account
    }

    pub fn secret_len(&self) -> usize {
        self.secret.len()
    }

    pub fn focus(&self) -> GreeterFocus {
        self.focus
    }

    pub fn attempt_id(&self) -> u64 {
        self.attempt_id
    }

    pub fn challenge(&self) -> Option<GreeterChallenge> {
        self.challenge
    }

    pub fn set_challenge(&mut self, challenge: Option<GreeterChallenge>) {
        self.challenge = challenge;
    }

    pub fn set_rescue_available(&mut self, available: bool) {
        self.rescue_available = available;
    }

    pub fn rescue_available(&self) -> bool {
        self.rescue_available
    }

    /// Reset the transient form to the empty account step without touching the
    /// persistent challenge. Called when a dependency or authentication result
    /// retires the current attempt.
    fn reset_form(&mut self) {
        self.account.clear();
        self.secret.clear();
        self.clear_selection();
        self.step = GreeterStep::Account;
        self.account_edited = false;
        self.focus = GreeterFocus::Account;
        self.two_field_direct = false;
        self.first_open_armed = false;
        self.selector_cursor = 0;
    }

    pub fn set_ready(&mut self) {
        self.phase = GreeterPhase::Ready;
        self.notice = GreeterNotice::None;
        self.secret.clear();
        self.account_edited = false;
        if self.purpose == GreeterPurpose::Login {
            self.account.clear();
            self.clear_selection();
            self.step = GreeterStep::Account;
            self.focus = GreeterFocus::Account;
            self.two_field_direct = false;
            if self.first_open_armed {
                self.first_open_armed = false;
                if self.single_account_eligible && self.account_candidates.len() == 1 {
                    let candidate = self.account_candidates[0].clone();
                    self.selected_ref = Some(candidate.opaque_ref);
                    self.avatar = AvatarState::Real;
                    self.account = candidate.display_name.chars().take(MAX_ACCOUNT).collect();
                    self.step = GreeterStep::Secret;
                    self.focus = GreeterFocus::Secret;
                    self.two_field_direct = true;
                }
            }
        } else {
            self.first_open_armed = false;
            self.two_field_direct = false;
            self.step = GreeterStep::Secret;
            self.focus = GreeterFocus::Secret;
        }
    }

    pub fn set_unavailable(&mut self) {
        self.phase = GreeterPhase::Unavailable;
        self.notice = GreeterNotice::None;
        self.reset_form();
    }

    /// Return to a fillable empty Greeter form after a submission acceptance
    /// failure while the trusted surface and input are still proven. The
    /// generic login-unavailable notice stays visible until the next action.
    pub fn show_login_unavailable(&mut self) {
        let unlock_account = (self.purpose == GreeterPurpose::Unlock).then(|| self.account.clone());
        self.phase = GreeterPhase::Ready;
        self.notice = GreeterNotice::LoginUnavailable;
        self.attempt_id += 1;
        self.reset_form();
        self.challenge = None;
        if let Some(account) = unlock_account {
            self.account = account;
            self.step = GreeterStep::Secret;
            self.focus = GreeterFocus::Secret;
        }
    }

    pub fn set_insufficient_viewport(&mut self) {
        self.phase = GreeterPhase::InsufficientViewport;
        self.secret.clear();
    }

    pub fn set_preparing(&mut self) {
        self.phase = GreeterPhase::Preparing;
        self.secret.clear();
    }

    pub fn status_label(&self) -> &'static str {
        if self.notice == GreeterNotice::LoginUnavailable {
            return "LOGIN UNAVAILABLE";
        }
        match self.phase {
            GreeterPhase::Ready if self.purpose == GreeterPurpose::Unlock => {
                "LOCKED - SIGN IN TO UNLOCK"
            }
            // ADR-021 option A: the open form states only that it can be
            // filled in, never that login is ready before submission.
            GreeterPhase::Ready => "",
            GreeterPhase::Authenticating => "VERIFYING IDENTITY",
            GreeterPhase::Preparing => "PREPARING DESKTOP",
            GreeterPhase::Failed => "LOGIN FAILED",
            GreeterPhase::Cancelled => "CANCELLED",
            GreeterPhase::Unavailable => "LOGIN UNAVAILABLE",
            GreeterPhase::InsufficientViewport => "DISPLAY TOO SMALL",
        }
    }

    fn can_accept_input(&self) -> bool {
        matches!(
            self.phase,
            GreeterPhase::Ready | GreeterPhase::Failed | GreeterPhase::Cancelled
        )
    }

    pub fn can_submit(&self) -> bool {
        self.can_accept_input()
            && self.step == GreeterStep::Secret
            && !self.account.is_empty()
            && !self.secret.is_empty()
            && self.challenge.is_some()
    }

    /// Move from the account step to the password step. Requires a non-empty
    /// account; the account-step Next button stays disabled and out of focus
    /// while the account is empty.
    pub fn advance_to_secret(&mut self) -> bool {
        if self.step != GreeterStep::Account || self.account.is_empty() {
            return false;
        }
        self.step = GreeterStep::Secret;
        self.focus = GreeterFocus::Secret;
        true
    }

    fn order(&self) -> Vec<GreeterFocus> {
        let mut order = Vec::new();
        if !self.can_accept_input() {
            return order;
        }
        if self.two_field_direct && self.purpose == GreeterPurpose::Login {
            order.push(GreeterFocus::Account);
            order.push(GreeterFocus::Secret);
            order.push(GreeterFocus::SignIn);
            if self.cancel_available() {
                order.push(GreeterFocus::Cancel);
            }
            if self.rescue_available {
                order.push(GreeterFocus::Rescue);
            }
            if self.osk_available {
                order.push(GreeterFocus::OskToggle);
            }
            return order;
        }
        if self.purpose == GreeterPurpose::Login && self.selector_visible() {
            order.push(GreeterFocus::Selector);
        }
        match self.step {
            GreeterStep::Account => {
                order.push(GreeterFocus::Account);
                order.push(GreeterFocus::Next);
            }
            GreeterStep::Secret => {
                order.push(GreeterFocus::Secret);
                order.push(GreeterFocus::SignIn);
            }
        }
        if self.cancel_available() {
            order.push(GreeterFocus::Cancel);
        }
        if self.rescue_available {
            order.push(GreeterFocus::Rescue);
        }
        if self.osk_available {
            order.push(GreeterFocus::OskToggle);
        }
        order
    }

    fn cancel_available(&self) -> bool {
        matches!(
            self.phase,
            GreeterPhase::Ready
                | GreeterPhase::Authenticating
                | GreeterPhase::Failed
                | GreeterPhase::Cancelled
        )
    }

    pub fn tab(&mut self, reverse: bool) -> bool {
        let order = self.order();
        if order.is_empty() {
            return false;
        }
        let position = order.iter().position(|focus| *focus == self.focus);
        let next = match (position, reverse) {
            (Some(index), false) => (index + 1) % order.len(),
            (Some(0), true) | (None, true) => order.len() - 1,
            (Some(index), true) => index - 1,
            (None, false) => 0,
        };
        self.focus = order[next];
        true
    }

    pub fn activate(&mut self) -> Option<GreeterAction> {
        match self.focus {
            GreeterFocus::Account if self.step == GreeterStep::Account => {
                self.advance_to_secret();
                None
            }
            GreeterFocus::Account if self.two_field_direct => {
                self.focus = GreeterFocus::Secret;
                None
            }
            GreeterFocus::Next if self.step == GreeterStep::Account => {
                self.advance_to_secret();
                None
            }
            GreeterFocus::SignIn if self.can_submit() => Some(GreeterAction::Submit),
            GreeterFocus::Cancel if self.cancel_available() => Some(GreeterAction::Cancel),
            GreeterFocus::Selector => {
                let index = self
                    .selector_cursor
                    .min(self.account_candidates.len().saturating_sub(1));
                self.select_account_at(index);
                None
            }
            _ => None,
        }
    }

    pub fn type_char(&mut self, character: char) -> bool {
        if !self.can_accept_input() || character.is_control() {
            return false;
        }
        match self.focus {
            GreeterFocus::Account => {
                // The first edit clears a transient single-account selection and
                // its avatar; the field then accepts free text directly.
                if self.selected_ref.is_some() && !self.account_edited {
                    self.clear_selection();
                    self.secret.clear();
                    self.account_edited = true;
                }
                if self.account.len() >= MAX_ACCOUNT {
                    return false;
                }
                self.account.push(character);
                true
            }
            GreeterFocus::Secret => {
                if self.secret.len() >= MAX_SECRET {
                    return false;
                }
                self.secret.push(character as u8);
                true
            }
            _ => false,
        }
    }

    pub fn backspace(&mut self) -> bool {
        if !self.can_accept_input() {
            return false;
        }
        match self.focus {
            GreeterFocus::Account => {
                if self.selected_ref.is_some() && !self.account_edited {
                    self.clear_selection();
                    self.secret.clear();
                    self.account_edited = true;
                    if self.account.is_empty() {
                        return true;
                    }
                    return self.account.pop().is_some();
                }
                self.account.pop().is_some()
            }
            GreeterFocus::Secret => self.secret.pop().is_some(),
            _ => false,
        }
    }

    /// Move the current credential out of the form for exactly one challenge.
    /// The caller must have already started the Seat authentication attempt
    /// and pass its fresh challenge.
    pub fn submit(&mut self, challenge: GreeterChallenge) -> Option<GreeterSubmission> {
        if !self.can_submit() {
            return None;
        }
        self.notice = GreeterNotice::None;
        self.attempt_id += 1;
        self.phase = GreeterPhase::Authenticating;
        self.challenge = Some(challenge);
        Some(GreeterSubmission {
            attempt_id: self.attempt_id,
            account: self.account.clone(),
            secret: std::mem::take(&mut self.secret),
            challenge,
            purpose: match self.purpose {
                GreeterPurpose::Login => AuthPurpose::Login,
                GreeterPurpose::Unlock => AuthPurpose::Unlock,
            },
        })
    }

    pub fn cancel(&mut self) -> bool {
        if !self.cancel_available() {
            return false;
        }
        self.attempt_id += 1;
        self.notice = GreeterNotice::None;
        self.phase = GreeterPhase::Cancelled;
        self.secret.clear();
        match self.purpose {
            GreeterPurpose::Login => self.reset_form(),
            GreeterPurpose::Unlock => {
                self.step = GreeterStep::Secret;
                self.focus = GreeterFocus::Secret;
            }
        }
        true
    }

    pub fn complete_success(&mut self, attempt_id: u64) -> bool {
        if self.phase != GreeterPhase::Authenticating || self.attempt_id != attempt_id {
            return false;
        }
        self.phase = GreeterPhase::Preparing;
        self.secret.clear();
        true
    }

    pub fn complete_denied(&mut self, attempt_id: u64) -> bool {
        if self.phase != GreeterPhase::Authenticating || self.attempt_id != attempt_id {
            return false;
        }
        self.notice = GreeterNotice::None;
        self.phase = GreeterPhase::Failed;
        self.reset_form();
        true
    }

    pub fn complete_unavailable(&mut self, attempt_id: u64) -> bool {
        if self.phase != GreeterPhase::Authenticating || self.attempt_id != attempt_id {
            return false;
        }
        self.phase = GreeterPhase::Ready;
        self.notice = GreeterNotice::LoginUnavailable;
        self.reset_form();
        true
    }

    pub fn complete_launch_failure(&mut self) -> bool {
        if !matches!(
            self.phase,
            GreeterPhase::Authenticating | GreeterPhase::Preparing
        ) {
            return false;
        }
        self.phase = GreeterPhase::Failed;
        self.reset_form();
        true
    }

    pub fn click(&mut self, width: u32, height: u32, x: u32, y: u32) -> Option<GreeterAction> {
        if matches!(
            self.phase,
            GreeterPhase::Preparing
                | GreeterPhase::InsufficientViewport
                | GreeterPhase::Unavailable
        ) {
            return None;
        }
        let layout = self.layout(width, height);
        if layout.mode == LayoutMode::TooSmall {
            return None;
        }
        if layout.cancel.contains(x, y) {
            self.focus = GreeterFocus::Cancel;
            return self.activate();
        }
        if !self.can_accept_input() {
            return None;
        }
        for (focus, rect) in [
            (GreeterFocus::Account, layout.account),
            (GreeterFocus::Secret, layout.secret),
            (GreeterFocus::Next, layout.next),
            (GreeterFocus::SignIn, layout.sign_in),
        ] {
            if rect.contains(x, y) {
                self.focus = focus;
                return self.activate();
            }
        }
        if let Some(selector) = layout.selector {
            if selector.contains(x, y) {
                self.focus = GreeterFocus::Selector;
                let row_start = selector.y + 18;
                let index = if y <= row_start {
                    0
                } else {
                    ((y - row_start) / 24) as usize
                };
                let index = index.min(self.account_candidates.len().saturating_sub(1));
                self.select_account_at(index);
                return None;
            }
        }
        if let Some(osk) = layout.osk {
            if osk.contains(x, y) {
                self.focus = GreeterFocus::OskToggle;
            }
        }
        if let Some(rescue) = layout.rescue {
            if rescue.contains(x, y) {
                self.focus = GreeterFocus::Rescue;
            }
        }
        None
    }

    pub fn frame(&self) -> GreeterFrame {
        GreeterFrame::from_view(self)
    }

    pub fn layout(&self, width: u32, height: u32) -> GreeterLayout {
        self.frame().layout(width, height)
    }

    pub fn render(&self, width: u32, height: u32) -> OwnedSurface {
        self.frame().render(width, height)
    }
}

/// Read-only drawing input for one Greeter frame.
///
/// The frame carries only bounded presentation facts: it never holds the
/// secret text and exposes no way to edit or submit the form. A caller may
/// render it after releasing the authority lock that produced it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GreeterFrame {
    phase: GreeterPhase,
    notice: GreeterNotice,
    purpose: GreeterPurpose,
    step: GreeterStep,
    focus: GreeterFocus,
    account: String,
    secret_len: usize,
    can_submit: bool,
    account_candidates: Vec<AccountCandidate>,
    selector_visible: bool,
    selected_display_name: Option<String>,
    selected_ref: Option<String>,
    selector_cursor: usize,
    two_field_direct: bool,
    network: NetworkState,
    rescue_available: bool,
    osk_available: bool,
}

impl GreeterFrame {
    fn from_view(view: &GreeterView) -> Self {
        GreeterFrame {
            phase: view.phase,
            notice: view.notice,
            purpose: view.purpose,
            step: view.step,
            focus: view.focus,
            account: view.account.clone(),
            secret_len: view.secret.len(),
            can_submit: view.can_submit(),
            account_candidates: view.account_candidates.clone(),
            selector_visible: view.selector_visible(),
            selected_display_name: view
                .selected_account()
                .map(|candidate| candidate.display_name.clone()),
            selected_ref: view.selected_ref.clone(),
            selector_cursor: view.selector_cursor,
            two_field_direct: view.two_field_direct,
            network: view.network,
            rescue_available: view.rescue_available,
            osk_available: view.osk_available,
        }
    }

    pub fn phase(&self) -> GreeterPhase {
        self.phase
    }

    pub fn notice(&self) -> GreeterNotice {
        self.notice
    }

    pub fn purpose(&self) -> GreeterPurpose {
        self.purpose
    }

    pub fn step(&self) -> GreeterStep {
        self.step
    }

    pub fn focus(&self) -> GreeterFocus {
        self.focus
    }

    pub fn account(&self) -> &str {
        &self.account
    }

    pub fn secret_len(&self) -> usize {
        self.secret_len
    }

    pub fn can_submit(&self) -> bool {
        self.can_submit
    }

    pub fn account_candidates(&self) -> &[AccountCandidate] {
        &self.account_candidates
    }

    pub fn selector_visible(&self) -> bool {
        self.selector_visible
    }

    pub fn selected_display_name(&self) -> Option<&str> {
        self.selected_display_name.as_deref()
    }

    pub fn two_field_direct(&self) -> bool {
        self.two_field_direct
    }

    pub fn network_state(&self) -> NetworkState {
        self.network
    }

    pub fn rescue_available(&self) -> bool {
        self.rescue_available
    }

    pub fn osk_available(&self) -> bool {
        self.osk_available
    }

    pub fn status_label(&self) -> &'static str {
        if self.notice == GreeterNotice::LoginUnavailable {
            return "LOGIN UNAVAILABLE";
        }
        match self.phase {
            GreeterPhase::Ready if self.purpose == GreeterPurpose::Unlock => {
                "LOCKED - SIGN IN TO UNLOCK"
            }
            GreeterPhase::Ready => "",
            GreeterPhase::Authenticating => "VERIFYING IDENTITY",
            GreeterPhase::Preparing => "PREPARING DESKTOP",
            GreeterPhase::Failed => "LOGIN FAILED",
            GreeterPhase::Cancelled => "CANCELLED",
            GreeterPhase::Unavailable => "LOGIN UNAVAILABLE",
            GreeterPhase::InsufficientViewport => "DISPLAY TOO SMALL",
        }
    }

    pub fn layout(&self, width: u32, height: u32) -> GreeterLayout {
        if width < MIN_WIDTH || height < MIN_STATUS_HEIGHT {
            return GreeterLayout {
                mode: LayoutMode::TooSmall,
                header: Rect {
                    x: 0,
                    y: 0,
                    width,
                    height: 0,
                },
                card: Rect {
                    x: 0,
                    y: 0,
                    width,
                    height,
                },
                status: Rect {
                    x: 0,
                    y: 0,
                    width,
                    height,
                },
                network: Rect {
                    x: 0,
                    y: 0,
                    width,
                    height,
                },
                selector: None,
                account: Rect {
                    x: 0,
                    y: 0,
                    width: 0,
                    height: 0,
                },
                secret: Rect {
                    x: 0,
                    y: 0,
                    width: 0,
                    height: 0,
                },
                next: Rect {
                    x: 0,
                    y: 0,
                    width: 0,
                    height: 0,
                },
                sign_in: Rect {
                    x: 0,
                    y: 0,
                    width: 0,
                    height: 0,
                },
                cancel: Rect {
                    x: 0,
                    y: 0,
                    width: 0,
                    height: 0,
                },
                osk: None,
                rescue: None,
            };
        }
        let mode = if width >= 640 && height >= 420 {
            LayoutMode::Wide
        } else {
            LayoutMode::Narrow
        };
        let margin = (width / 16).clamp(16, 64);
        let card_width = if mode == LayoutMode::Wide {
            width.saturating_sub(margin * 2).min(560)
        } else {
            width.saturating_sub(margin * 2)
        };
        let card_x = (width - card_width) / 2;
        let header_height = (height / 10).clamp(36, 56);
        let card_y = header_height + 8;
        let card_height = height.saturating_sub(card_y + 8);
        let inner_x = card_x + 24;
        let inner_width = card_width.saturating_sub(48);
        let status_y = card_y + 12;
        let network_y = status_y + 28;
        let selector = self.selector_visible.then_some(Rect {
            x: inner_x,
            y: network_y + 24,
            width: inner_width,
            height: 18 + 24 * self.account_candidates.len().max(1) as u32,
        });
        let field_top = match selector {
            Some(selector) => selector.y + selector.height + 12,
            None => network_y + 24,
        };
        let field_height = 40;
        let gap = 14;
        let account = Rect {
            x: inner_x,
            y: field_top,
            width: inner_width,
            height: field_height,
        };
        let secret = Rect {
            x: inner_x,
            y: field_top + field_height + gap + 12,
            width: inner_width,
            height: field_height,
        };
        let button_y = secret.y + field_height + 16;
        let button_width = (inner_width / 3).max(96);
        let next = Rect {
            x: inner_x,
            y: button_y,
            width: button_width,
            height: 36,
        };
        let sign_in = Rect {
            x: inner_x,
            y: button_y,
            width: button_width,
            height: 36,
        };
        let cancel = Rect {
            x: inner_x + button_width + 16,
            y: button_y,
            width: button_width,
            height: 36,
        };
        let osk = self.osk_available.then_some(Rect {
            x: inner_x + button_width + 16,
            y: button_y + 44,
            width: button_width,
            height: 24,
        });
        let rescue = self.rescue_available.then_some(Rect {
            x: inner_x,
            y: button_y + 44,
            width: inner_width,
            height: 24,
        });
        GreeterLayout {
            mode,
            header: Rect {
                x: 0,
                y: 0,
                width,
                height: header_height,
            },
            card: Rect {
                x: card_x,
                y: card_y,
                width: card_width,
                height: card_height,
            },
            status: Rect {
                x: inner_x,
                y: status_y,
                width: inner_width,
                height: 28,
            },
            network: Rect {
                x: inner_x,
                y: network_y,
                width: inner_width,
                height: 22,
            },
            selector,
            account,
            secret,
            next,
            sign_in,
            cancel,
            osk,
            rescue,
        }
    }

    pub fn render(&self, width: u32, height: u32) -> OwnedSurface {
        let mut surface = OwnedSurface::new(width, height, FORMAT_XRGB8888);
        fill_rect(&mut surface, 0, 0, width, height, 0xff0b_1220);
        let layout = self.layout(width, height);
        if layout.mode == LayoutMode::TooSmall {
            let y = height / 2;
            draw_centered(&mut surface, y, self.status_label(), 2, 0xffff_6b6b);
            return surface;
        }
        stroke_rect(
            &mut surface,
            layout.header.x,
            layout.header.y,
            layout.header.width,
            layout.header.height,
            0xff23_3348,
        );
        fill_rect(
            &mut surface,
            layout.card.x,
            layout.card.y,
            layout.card.width,
            layout.card.height,
            0xff12_1b2b,
        );
        stroke_rect(
            &mut surface,
            layout.card.x,
            layout.card.y,
            layout.card.width,
            layout.card.height,
            0xff3d_7cff,
        );
        let status_color = if self.notice == GreeterNotice::LoginUnavailable {
            0xffff_9f43
        } else {
            match self.phase {
                GreeterPhase::Failed => 0xffff_6b6b,
                GreeterPhase::Cancelled => 0xffff_d479,
                GreeterPhase::Unavailable | GreeterPhase::InsufficientViewport => 0xffff_9f43,
                GreeterPhase::Preparing => 0xff8f_b6ff,
                _ => 0xff7d_ffa6,
            }
        };
        draw_text(
            &mut surface,
            layout.status.x,
            layout.status.y,
            self.status_label(),
            2,
            status_color,
        );
        draw_text(
            &mut surface,
            layout.network.x,
            layout.network.y,
            self.network.label(),
            1,
            0xff9d_b4d0,
        );
        if !matches!(
            self.phase,
            GreeterPhase::Preparing
                | GreeterPhase::Unavailable
                | GreeterPhase::InsufficientViewport
        ) {
            if let Some(selector) = layout.selector {
                draw_text(
                    &mut surface,
                    selector.x,
                    selector.y,
                    "ACCOUNTS",
                    1,
                    0xff9d_b4d0,
                );
                for (index, candidate) in self.account_candidates.iter().enumerate() {
                    let row = Rect {
                        x: selector.x,
                        y: selector.y + 18 + index as u32 * 24,
                        width: selector.width,
                        height: 22,
                    };
                    let selected =
                        self.selected_ref.as_deref() == Some(candidate.opaque_ref.as_str());
                    let focused =
                        self.focus == GreeterFocus::Selector && self.selector_cursor == index;
                    fill_rect(
                        &mut surface,
                        row.x,
                        row.y,
                        row.width,
                        row.height,
                        if selected { 0xff1f_3a5c } else { 0xff12_1b2b },
                    );
                    stroke_rect(
                        &mut surface,
                        row.x,
                        row.y,
                        row.width,
                        row.height,
                        if focused { 0xff3d_7cff } else { 0xff2b_3a50 },
                    );
                    let dot = Rect {
                        x: row.x + 8,
                        y: row.y + 6,
                        width: 10,
                        height: 10,
                    };
                    fill_rect(
                        &mut surface,
                        dot.x,
                        dot.y,
                        dot.width,
                        dot.height,
                        if selected { 0xff3d_7cff } else { 0xff2b_3a50 },
                    );
                    draw_text(
                        &mut surface,
                        row.x + 26,
                        row.y + 4,
                        &candidate.display_name,
                        2,
                        0xffff_ffff,
                    );
                }
            }
            if self.step == GreeterStep::Account || self.two_field_direct {
                draw_field(
                    &mut surface,
                    layout.account,
                    "ACCOUNT",
                    &self.account,
                    self.focus == GreeterFocus::Account,
                    None,
                );
            }
            if self.step == GreeterStep::Account {
                draw_button(
                    &mut surface,
                    layout.next,
                    "NEXT",
                    self.focus == GreeterFocus::Next,
                    !self.account.is_empty(),
                );
            } else {
                draw_field(
                    &mut surface,
                    layout.secret,
                    "PASSWORD",
                    "",
                    self.focus == GreeterFocus::Secret,
                    Some(self.secret_len),
                );
                draw_button(
                    &mut surface,
                    layout.sign_in,
                    "SIGN IN",
                    self.focus == GreeterFocus::SignIn,
                    self.can_submit(),
                );
            }
            draw_button(
                &mut surface,
                layout.cancel,
                "CANCEL",
                self.focus == GreeterFocus::Cancel,
                true,
            );
        } else if self.phase == GreeterPhase::Preparing {
            draw_button(
                &mut surface,
                layout.cancel,
                "CANCEL",
                self.focus == GreeterFocus::Cancel,
                false,
            );
        }
        if let Some(rescue) = layout.rescue {
            draw_text(
                &mut surface,
                rescue.x,
                rescue.y,
                "LOCAL RESCUE AVAILABLE",
                1,
                0xffc8_d4e8,
            );
        }
        if let Some(osk) = layout.osk {
            draw_text(&mut surface, osk.x, osk.y, "OSK", 1, 0xffc8_d4e8);
        }
        surface
    }
}

fn draw_field(
    surface: &mut OwnedSurface,
    rect: Rect,
    label: &str,
    value: &str,
    focused: bool,
    masked_len: Option<usize>,
) {
    draw_text(
        surface,
        rect.x,
        rect.y.saturating_sub(14),
        label,
        1,
        0xff9d_b4d0,
    );
    fill_rect(
        surface,
        rect.x,
        rect.y,
        rect.width,
        rect.height,
        0xff08_1018,
    );
    stroke_rect(
        surface,
        rect.x,
        rect.y,
        rect.width,
        rect.height,
        if focused { 0xff3d_7cff } else { 0xff2b_3a50 },
    );
    if focused {
        stroke_rect(
            surface,
            rect.x.saturating_sub(2),
            rect.y.saturating_sub(2),
            rect.width + 4,
            rect.height + 4,
            0xff3d_7cff,
        );
    }
    let text = match masked_len {
        Some(length) => "*".repeat(length),
        None => value.to_string(),
    };
    if !text.is_empty() {
        draw_text(surface, rect.x + 12, rect.y + 16, &text, 2, 0xffff_ffff);
    }
}

fn draw_button(surface: &mut OwnedSurface, rect: Rect, label: &str, focused: bool, enabled: bool) {
    let fill = if !enabled {
        0xff1c_2634
    } else if focused {
        0xff3d_7cff
    } else {
        0xff1f_2e44
    };
    fill_rect(surface, rect.x, rect.y, rect.width, rect.height, fill);
    stroke_rect(
        surface,
        rect.x,
        rect.y,
        rect.width,
        rect.height,
        if focused { 0xffff_ffff } else { 0xff3d_7cff },
    );
    let text_width = text_width(label, 1);
    draw_text(
        surface,
        rect.x + rect.width.saturating_sub(text_width) / 2,
        rect.y + 16,
        label,
        1,
        if enabled { 0xffff_ffff } else { 0xff6b_7a8d },
    );
}

fn fill_rect(surface: &mut OwnedSurface, x: u32, y: u32, w: u32, h: u32, color: u32) {
    let x_end = x.saturating_add(w).min(surface.width);
    let y_end = y.saturating_add(h).min(surface.height);
    let b = (color & 0xff) as u8;
    let g = ((color >> 8) & 0xff) as u8;
    let r = ((color >> 16) & 0xff) as u8;
    for row in y..y_end {
        let base = row as usize * surface.stride as usize;
        for col in x..x_end {
            let index = base + col as usize * 4;
            surface.pixels[index] = b;
            surface.pixels[index + 1] = g;
            surface.pixels[index + 2] = r;
            surface.pixels[index + 3] = 0xff;
        }
    }
}

fn stroke_rect(surface: &mut OwnedSurface, x: u32, y: u32, w: u32, h: u32, color: u32) {
    fill_rect(surface, x, y, w, 2, color);
    fill_rect(
        surface,
        x,
        y.saturating_add(h).saturating_sub(2),
        w,
        2,
        color,
    );
    fill_rect(surface, x, y, 2, h, color);
    fill_rect(
        surface,
        x.saturating_add(w).saturating_sub(2),
        y,
        2,
        h,
        color,
    );
}

fn draw_centered(surface: &mut OwnedSurface, y: u32, text: &str, scale: u32, color: u32) {
    let width = text_width(text, scale);
    draw_text(
        surface,
        surface.width.saturating_sub(width) / 2,
        y,
        text,
        scale,
        color,
    );
}

fn draw_text(surface: &mut OwnedSurface, x: u32, y: u32, text: &str, scale: u32, color: u32) {
    let mut cursor = x;
    for character in text.chars() {
        let glyph = glyph(character);
        for (row, bits) in glyph.iter().enumerate() {
            for col in 0..5u32 {
                if bits & (1 << (4 - col)) != 0 {
                    fill_rect(
                        surface,
                        cursor + col * scale,
                        y + row as u32 * scale,
                        scale,
                        scale,
                        color,
                    );
                }
            }
        }
        cursor = cursor.saturating_add(6 * scale);
    }
}

fn text_width(text: &str, scale: u32) -> u32 {
    text.chars().count() as u32 * 6 * scale
}

fn glyph(character: char) -> [u8; 7] {
    match character.to_ascii_uppercase() {
        'A' => [0x0e, 0x11, 0x11, 0x1f, 0x11, 0x11, 0x11],
        'B' => [0x1e, 0x11, 0x11, 0x1e, 0x11, 0x11, 0x1e],
        'C' => [0x0e, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0e],
        'D' => [0x1e, 0x11, 0x11, 0x11, 0x11, 0x11, 0x1e],
        'E' => [0x1f, 0x10, 0x10, 0x1e, 0x10, 0x10, 0x1f],
        'F' => [0x1f, 0x10, 0x10, 0x1e, 0x10, 0x10, 0x10],
        'G' => [0x0e, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0e],
        'H' => [0x11, 0x11, 0x11, 0x1f, 0x11, 0x11, 0x11],
        'I' => [0x1f, 0x04, 0x04, 0x04, 0x04, 0x04, 0x1f],
        'J' => [0x07, 0x02, 0x02, 0x02, 0x02, 0x12, 0x0c],
        'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1f],
        'M' => [0x11, 0x1b, 0x15, 0x15, 0x11, 0x11, 0x11],
        'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        'O' => [0x0e, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0e],
        'P' => [0x1e, 0x11, 0x11, 0x1e, 0x10, 0x10, 0x10],
        'Q' => [0x0e, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0d],
        'R' => [0x1e, 0x11, 0x11, 0x1e, 0x14, 0x12, 0x11],
        'S' => [0x0f, 0x10, 0x10, 0x0e, 0x01, 0x01, 0x1e],
        'T' => [0x1f, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0e],
        'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0a, 0x04],
        'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x15, 0x0a],
        'X' => [0x11, 0x11, 0x0a, 0x04, 0x0a, 0x11, 0x11],
        'Y' => [0x11, 0x11, 0x0a, 0x04, 0x04, 0x04, 0x04],
        'Z' => [0x1f, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1f],
        '0' => [0x0e, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0e],
        '1' => [0x04, 0x0c, 0x04, 0x04, 0x04, 0x04, 0x0e],
        '2' => [0x0e, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1f],
        '3' => [0x1f, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0e],
        '4' => [0x02, 0x06, 0x0a, 0x12, 0x1f, 0x02, 0x02],
        '5' => [0x1f, 0x10, 0x1e, 0x01, 0x01, 0x11, 0x0e],
        '6' => [0x06, 0x08, 0x10, 0x1e, 0x11, 0x11, 0x0e],
        '7' => [0x1f, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0e, 0x11, 0x11, 0x0e, 0x11, 0x11, 0x0e],
        '9' => [0x0e, 0x11, 0x11, 0x0f, 0x01, 0x02, 0x0c],
        ' ' => [0; 7],
        '-' => [0, 0, 0, 0x1f, 0, 0, 0],
        '.' => [0, 0, 0, 0, 0, 0x0c, 0x0c],
        ':' => [0, 0x0c, 0x0c, 0, 0x0c, 0x0c, 0],
        '/' => [0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10],
        '*' => [0, 0x0a, 0x04, 0x1f, 0x04, 0x0a, 0],
        '?' => [0x0e, 0x11, 0x01, 0x02, 0x04, 0, 0x04],
        '!' => [0x04, 0x04, 0x04, 0x04, 0x04, 0, 0x04],
        _ => [0x1f, 0x11, 0x01, 0x02, 0x04, 0, 0x04],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view() -> GreeterView {
        let mut view = GreeterView::new(true, true);
        view.set_challenge(Some(GreeterChallenge {
            id: 7,
            generation: 3,
        }));
        view
    }

    fn type_text(view: &mut GreeterView, text: &str) {
        for character in text.chars() {
            assert!(view.type_char(character));
        }
    }

    #[test]
    fn account_step_then_next_then_secret_step() {
        let mut greeter = view();
        assert_eq!(greeter.step(), GreeterStep::Account);
        assert_eq!(greeter.focus(), GreeterFocus::Account);
        type_text(&mut greeter, "alice");
        assert!(greeter.advance_to_secret());
        assert_eq!(greeter.step(), GreeterStep::Secret);
        assert_eq!(greeter.focus(), GreeterFocus::Secret);
        type_text(&mut greeter, "hunter2");
        let submission = greeter
            .submit(GreeterChallenge {
                id: 1,
                generation: 1,
            })
            .expect("submit");
        assert_eq!(submission.account, "alice");
    }

    #[test]
    fn empty_account_next_is_disabled_and_enter_does_not_advance() {
        let mut greeter = view();
        assert!(!greeter.advance_to_secret());
        assert_eq!(greeter.step(), GreeterStep::Account);
        assert!(!greeter.can_submit());
        greeter.focus = GreeterFocus::Next;
        assert!(greeter.activate().is_none());
        assert_eq!(greeter.step(), GreeterStep::Account);
    }

    #[test]
    fn multi_account_selector_focus_order_wraps_within_the_step() {
        let mut greeter = view();
        greeter.set_account_candidates(vec![
            AccountCandidate {
                display_name: "alice".to_string(),
                opaque_ref: "r1".to_string(),
            },
            AccountCandidate {
                display_name: "bob".to_string(),
                opaque_ref: "r2".to_string(),
            },
        ]);
        assert!(greeter.selector_visible());
        assert_eq!(greeter.focus(), GreeterFocus::Account);
        greeter.tab(true);
        assert_eq!(greeter.focus(), GreeterFocus::Selector);
        greeter.tab(false);
        assert_eq!(greeter.focus(), GreeterFocus::Account);
        greeter.tab(false);
        assert_eq!(greeter.focus(), GreeterFocus::Next);
        greeter.focus = GreeterFocus::Account;
        type_text(&mut greeter, "alice");
        greeter.focus = GreeterFocus::Selector;
        assert!(greeter.select_account("r1"));
        assert!(greeter.selected_account().is_some());
        assert_eq!(greeter.avatar(), AvatarState::Real);
    }

    #[test]
    fn selecting_in_secret_step_clears_the_secret_and_keeps_the_step() {
        let mut greeter = view();
        greeter.set_account_candidates(vec![
            AccountCandidate {
                display_name: "alice".to_string(),
                opaque_ref: "r1".to_string(),
            },
            AccountCandidate {
                display_name: "bob".to_string(),
                opaque_ref: "r2".to_string(),
            },
        ]);
        greeter.select_account("r1");
        assert!(greeter.advance_to_secret());
        type_text(&mut greeter, "hunter2");
        assert!(greeter.select_account("r2"));
        assert_eq!(greeter.step(), GreeterStep::Secret);
        assert_eq!(greeter.secret_len(), 0);
        assert_eq!(greeter.focus(), GreeterFocus::Secret);
    }

    #[test]
    fn single_account_exception_edit_clears_selection_and_secret() {
        let mut greeter = view();
        greeter.set_account_candidates(vec![AccountCandidate {
            display_name: "alice".to_string(),
            opaque_ref: "r1".to_string(),
        }]);
        assert!(!greeter.selector_visible());
        greeter.select_account("r1");
        assert!(greeter.advance_to_secret());
        greeter.focus = GreeterFocus::Account;
        type_text(&mut greeter, "x");
        assert!(greeter.selected_account().is_none());
        assert_eq!(greeter.avatar(), AvatarState::Default);
        assert_eq!(greeter.step(), GreeterStep::Secret);
    }

    #[test]
    fn failed_login_resets_to_an_empty_account_step() {
        let mut greeter = view();
        type_text(&mut greeter, "alice");
        assert!(greeter.advance_to_secret());
        type_text(&mut greeter, "hunter2");
        let submission = greeter
            .submit(GreeterChallenge {
                id: 8,
                generation: 4,
            })
            .expect("submit");
        assert!(greeter.complete_denied(submission.attempt_id));
        assert_eq!(greeter.phase(), GreeterPhase::Failed);
        assert_eq!(greeter.step(), GreeterStep::Account);
        assert_eq!(greeter.focus(), GreeterFocus::Account);
        assert_eq!(greeter.account(), "");
        assert_eq!(greeter.secret_len(), 0);
    }

    #[test]
    fn unavailable_dependency_failure_returns_a_fillable_empty_form() {
        let mut greeter = view();
        type_text(&mut greeter, "alice");
        assert!(greeter.advance_to_secret());
        type_text(&mut greeter, "hunter2");
        let submission = greeter
            .submit(GreeterChallenge {
                id: 1,
                generation: 1,
            })
            .expect("submit");
        assert!(greeter.complete_unavailable(submission.attempt_id));
        assert_eq!(greeter.phase(), GreeterPhase::Ready);
        assert_eq!(greeter.notice(), GreeterNotice::LoginUnavailable);
        assert_eq!(greeter.status_label(), "LOGIN UNAVAILABLE");
        assert_eq!(greeter.step(), GreeterStep::Account);
        assert_eq!(greeter.account(), "");
        assert_eq!(greeter.secret_len(), 0);
        assert_eq!(greeter.focus(), GreeterFocus::Account);
        assert!(greeter.type_char('b'));
        assert_eq!(greeter.account(), "b");
    }

    #[test]
    fn fillable_form_has_no_pre_submit_ready_hint() {
        let mut greeter = view();
        assert_eq!(greeter.phase(), GreeterPhase::Ready);
        assert_eq!(greeter.notice(), GreeterNotice::None);
        assert_eq!(greeter.status_label(), "");
        type_text(&mut greeter, "alice");
        assert!(greeter.advance_to_secret());
        assert_eq!(greeter.status_label(), "");
        type_text(&mut greeter, "hunter2");
        let submission = greeter
            .submit(GreeterChallenge {
                id: 1,
                generation: 1,
            })
            .expect("submit");
        assert_eq!(greeter.status_label(), "VERIFYING IDENTITY");
        let _ = submission;
        assert!(greeter.cancel());
        assert_eq!(greeter.status_label(), "CANCELLED");
    }

    #[test]
    fn cancel_invalidates_the_attempt_and_ignores_a_late_success() {
        let mut greeter = view();
        type_text(&mut greeter, "alice");
        assert!(greeter.advance_to_secret());
        type_text(&mut greeter, "hunter2");
        let submission = greeter
            .submit(GreeterChallenge {
                id: 9,
                generation: 5,
            })
            .expect("submit");
        assert!(greeter.cancel());
        assert_eq!(greeter.phase(), GreeterPhase::Cancelled);
        assert!(!greeter.complete_success(submission.attempt_id));
        assert_eq!(greeter.step(), GreeterStep::Account);
        assert_eq!(greeter.account(), "");
        assert_eq!(greeter.secret_len(), 0);
    }

    #[test]
    fn cancel_on_unlock_keeps_the_locked_account() {
        let mut greeter = view();
        greeter.set_purpose(GreeterPurpose::Unlock);
        greeter.set_unlock_identity("alice");
        greeter.set_challenge(Some(GreeterChallenge {
            id: 4,
            generation: 2,
        }));
        type_text(&mut greeter, "hunter2");
        assert!(greeter
            .submit(GreeterChallenge {
                id: 4,
                generation: 2,
            })
            .is_some());
        assert!(greeter.cancel());
        assert_eq!(greeter.account(), "alice");
        assert_eq!(greeter.secret_len(), 0);
        assert_eq!(greeter.step(), GreeterStep::Secret);
        assert_eq!(greeter.focus(), GreeterFocus::Secret);
    }

    #[test]
    fn submit_button_is_only_reachable_from_the_secret_step() {
        let mut greeter = view();
        type_text(&mut greeter, "alice");
        greeter.focus = GreeterFocus::SignIn;
        assert!(greeter.activate().is_none());
        assert_eq!(greeter.step(), GreeterStep::Account);
    }

    #[test]
    fn rendered_surface_is_opaque_and_focus_changes_the_field_border() {
        let mut greeter = view();
        let unfocused = greeter.render(640, 480);
        let layout = greeter.layout(640, 480);
        let index =
            layout.account.y as usize * unfocused.stride as usize + layout.account.x as usize * 4;
        let before = unfocused.pixels[index..index + 4].to_vec();
        greeter.tab(false);
        let focused = greeter.render(640, 480);
        let after = &focused.pixels[index..index + 4];
        assert_ne!(before.as_slice(), after);
    }

    #[test]
    fn secret_text_is_masked_in_the_rendered_form() {
        let mut first = view();
        type_text(&mut first, "alice");
        assert!(first.advance_to_secret());
        type_text(&mut first, "hunter2");
        let mut second = view();
        type_text(&mut second, "alice");
        assert!(second.advance_to_secret());
        type_text(&mut second, "abcdefg");
        assert_eq!(first.secret_len(), 7);
        assert_eq!(second.secret_len(), 7);
        let first_surface = first.render(640, 480);
        let second_surface = second.render(640, 480);
        assert_eq!(first_surface.pixels, second_surface.pixels);
    }

    #[test]
    fn account_and_secret_length_limits_are_enforced() {
        let mut greeter = view();
        type_text(&mut greeter, &"a".repeat(MAX_ACCOUNT));
        assert!(!greeter.type_char('b'));
        assert!(greeter.advance_to_secret());
        type_text(&mut greeter, &"s".repeat(MAX_SECRET));
        assert!(!greeter.type_char('t'));
        assert_eq!(greeter.account().len(), MAX_ACCOUNT);
        assert_eq!(greeter.secret_len(), MAX_SECRET);
    }

    #[test]
    fn narrow_layout_stacks_status_before_fields_and_buttons_stay_visible() {
        let greeter = view();
        let narrow = greeter.layout(480, 360);
        assert_eq!(narrow.mode, LayoutMode::Narrow);
        assert!(narrow.status.y < narrow.account.y);
        assert!(narrow.cancel.y + narrow.cancel.height < 360);
        let wide = greeter.layout(1280, 720);
        assert_eq!(wide.mode, LayoutMode::Wide);
        let too_small = greeter.layout(200, 100);
        assert_eq!(too_small.mode, LayoutMode::TooSmall);
    }

    #[test]
    fn network_state_labels_are_read_only_facts() {
        assert_eq!(NetworkState::Connected.label(), "CONNECTED");
        assert_eq!(NetworkState::Disconnected.label(), "DISCONNECTED");
        assert_eq!(NetworkState::Unknown.label(), "STATUS UNKNOWN");
    }
}

#[cfg(test)]
mod single_account_exception_tests {
    use super::*;

    fn candidate(display_name: &str, opaque_ref: &str) -> AccountCandidate {
        AccountCandidate {
            display_name: display_name.to_string(),
            opaque_ref: opaque_ref.to_string(),
        }
    }

    fn ready_view() -> GreeterView {
        let mut view = GreeterView::new(false, false);
        view.set_challenge(Some(GreeterChallenge {
            id: 9,
            generation: 2,
        }));
        view
    }

    #[test]
    fn single_account_first_open_prefills_transiently_and_focuses_secret() {
        let mut view = ready_view();
        view.set_account_projection(vec![candidate("alice", "r1")], true, 1);
        assert!(!view.selector_visible());
        view.arm_first_open_exception();
        view.set_ready();
        assert_eq!(view.selected_ref(), Some("r1"));
        assert_eq!(view.avatar(), AvatarState::Real);
        assert_eq!(view.account(), "alice");
        assert_eq!(view.step(), GreeterStep::Secret);
        assert_eq!(view.focus(), GreeterFocus::Secret);
        assert!(view.two_field_direct());
        assert!(view.tab(false));
        assert_eq!(view.focus(), GreeterFocus::SignIn);
        assert!(view.tab(false));
        assert_eq!(view.focus(), GreeterFocus::Cancel);
        assert!(view.tab(false));
        assert_eq!(view.focus(), GreeterFocus::Account);
        assert!(view.tab(true));
        assert_eq!(view.focus(), GreeterFocus::Cancel);
        assert!(view.tab(true));
        assert_eq!(view.focus(), GreeterFocus::SignIn);
        assert!(view.tab(true));
        assert_eq!(view.focus(), GreeterFocus::Secret);
    }

    #[test]
    fn first_account_edit_clears_selection_avatar_and_secret_even_retyping_same_name() {
        let mut view = ready_view();
        view.set_account_projection(vec![candidate("alice", "r1")], true, 1);
        view.arm_first_open_exception();
        view.set_ready();
        for character in "hunter2".chars() {
            assert!(view.type_char(character));
        }
        assert!(view.tab(false));
        assert!(view.tab(false));
        assert!(view.tab(false));
        assert_eq!(view.focus(), GreeterFocus::Account);
        assert!(view.type_char('x'));
        assert_eq!(view.selected_ref(), None);
        assert_eq!(view.avatar(), AvatarState::Default);
        assert_eq!(view.secret_len(), 0);
        assert_eq!(view.account(), "alicex");
        for _ in 0..6 {
            assert!(view.backspace());
        }
        assert_eq!(view.account(), "");
        for character in "alice".chars() {
            assert!(view.type_char(character));
        }
        assert_eq!(view.account(), "alice");
        assert_eq!(view.selected_ref(), None);
        assert_eq!(view.avatar(), AvatarState::Default);
        assert!(view.two_field_direct());
        assert!(view.tab(false));
        assert_eq!(view.focus(), GreeterFocus::Secret);
        assert!(view.type_char('s'));
        assert!(view.can_submit());
    }

    #[test]
    fn first_backspace_edit_clears_selection_before_changing_text() {
        let mut view = ready_view();
        view.set_account_projection(vec![candidate("alice", "r1")], true, 1);
        view.arm_first_open_exception();
        view.set_ready();
        assert!(view.tab(false));
        assert!(view.tab(false));
        assert!(view.tab(false));
        assert_eq!(view.focus(), GreeterFocus::Account);
        assert!(view.backspace());
        assert_eq!(view.selected_ref(), None);
        assert_eq!(view.avatar(), AvatarState::Default);
        assert_eq!(view.account(), "alic");
        assert_eq!(view.step(), GreeterStep::Secret);
    }

    #[test]
    fn denied_or_cancelled_attempt_does_not_reselect_on_the_same_view() {
        let mut view = ready_view();
        view.set_account_projection(vec![candidate("alice", "r1")], true, 1);
        view.arm_first_open_exception();
        view.set_ready();
        assert!(view.type_char('s'));
        view.show_login_unavailable();
        assert_eq!(view.selected_ref(), None);
        assert_eq!(view.avatar(), AvatarState::Default);
        assert_eq!(view.account(), "");
        assert_eq!(view.step(), GreeterStep::Account);
        assert_eq!(view.focus(), GreeterFocus::Account);
        view.set_ready();
        assert_eq!(view.selected_ref(), None);
        assert_eq!(view.account(), "");
        assert_eq!(view.focus(), GreeterFocus::Account);
    }

    #[test]
    fn multi_account_selector_is_visible_and_initially_unselected() {
        let mut view = ready_view();
        view.set_account_projection(
            vec![candidate("alice", "r1"), candidate("bob", "r2")],
            false,
            4,
        );
        view.arm_first_open_exception();
        view.set_ready();
        assert!(view.selector_visible());
        assert_eq!(view.selected_ref(), None);
        assert_eq!(view.avatar(), AvatarState::Default);
        assert_eq!(view.step(), GreeterStep::Account);
        assert_eq!(view.focus(), GreeterFocus::Account);
        assert!(!view.two_field_direct());
        assert!(view.tab(true));
        assert_eq!(view.focus(), GreeterFocus::Selector);
        assert!(view.selector_move(1));
        assert_eq!(view.selector_cursor(), 1);
        assert_eq!(view.selected_ref(), None);
        assert!(view.activate().is_none());
        assert_eq!(view.selected_ref(), Some("r2"));
        assert_eq!(view.account(), "bob");
        assert_eq!(view.avatar(), AvatarState::Real);
    }

    #[test]
    fn projection_generation_change_resets_form_and_never_autoselects() {
        let mut view = ready_view();
        view.set_account_projection(vec![candidate("alice", "r1")], true, 1);
        view.arm_first_open_exception();
        view.set_ready();
        assert_eq!(view.selected_ref(), Some("r1"));
        view.set_account_projection(
            vec![candidate("alice", "r2"), candidate("bob", "r3")],
            false,
            2,
        );
        assert_eq!(view.selected_ref(), None);
        assert_eq!(view.avatar(), AvatarState::Default);
        assert_eq!(view.account(), "");
        assert_eq!(view.secret_len(), 0);
        assert_eq!(view.focus(), GreeterFocus::Account);
        assert_eq!(view.step(), GreeterStep::Account);
        assert!(view.selector_visible());
        assert!(!view.two_field_direct());
        assert!(!view.first_open_armed);
        view.set_ready();
        assert_eq!(view.selected_ref(), None);
        assert_eq!(view.account(), "");
    }

    #[test]
    fn direct_fill_remains_available_without_any_candidate() {
        let mut view = ready_view();
        view.set_account_projection(Vec::new(), false, 3);
        view.arm_first_open_exception();
        view.set_ready();
        assert!(!view.selector_visible());
        assert_eq!(view.selected_ref(), None);
        assert_eq!(view.focus(), GreeterFocus::Account);
        for character in "carol".chars() {
            assert!(view.type_char(character));
        }
        assert!(view.advance_to_secret());
        for character in "secret".chars() {
            assert!(view.type_char(character));
        }
        assert!(view.can_submit());
    }
}

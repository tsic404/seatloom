//! Built-in Greeter form: focus, attempt lifetime and trusted-surface pixels.
//!
//! The form owns only transient Seat state. It never authenticates, starts a
//! session or reports a desktop as ready; those facts belong to the login
//! authority, PAM and the lifecycle state machine. A secret moves out of the
//! form exactly once per attempt and is zeroized on cancellation or rejection.

use std::fmt;

use crate::auth::{AuthPurpose, Secret};
use crate::render::{OwnedSurface, FORMAT_XRGB8888};

pub const MIN_WIDTH: u32 = 320;
pub const MIN_HEIGHT: u32 = 280;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GreeterFocus {
    Account,
    Secret,
    SignIn,
    Cancel,
    Rescue,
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
    pub account: Rect,
    pub secret: Rect,
    pub sign_in: Rect,
    pub cancel: Rect,
    pub rescue: Option<Rect>,
}

pub struct GreeterView {
    seat_label: String,
    host_label: String,
    phase: GreeterPhase,
    purpose: GreeterPurpose,
    account: String,
    secret: Secret,
    focus: GreeterFocus,
    attempt_id: u64,
    challenge: Option<GreeterChallenge>,
    rescue_available: bool,
}

impl fmt::Debug for GreeterView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GreeterView")
            .field("phase", &self.phase)
            .field("purpose", &self.purpose)
            .field("focus", &self.focus)
            .field("account_len", &self.account.len())
            .field("secret_len", &self.secret.len())
            .field("attempt_id", &self.attempt_id)
            .finish()
    }
}

impl GreeterView {
    pub fn new(seat_label: &str, host_label: &str, rescue_available: bool) -> Self {
        GreeterView {
            seat_label: seat_label.to_string(),
            host_label: host_label.to_string(),
            phase: GreeterPhase::Ready,
            purpose: GreeterPurpose::Login,
            account: String::new(),
            secret: Secret::new(),
            focus: GreeterFocus::Account,
            attempt_id: 0,
            challenge: None,
            rescue_available,
        }
    }

    pub fn phase(&self) -> GreeterPhase {
        self.phase
    }

    pub fn purpose(&self) -> GreeterPurpose {
        self.purpose
    }

    pub fn set_purpose(&mut self, purpose: GreeterPurpose) {
        self.purpose = purpose;
    }

    /// Prefill the account for an unlock challenge and move focus to the
    /// credential field; the account cannot be changed while locked.
    pub fn set_unlock_identity(&mut self, account: &str) {
        self.account = account.chars().take(MAX_ACCOUNT).collect();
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

    pub fn set_ready(&mut self) {
        self.phase = GreeterPhase::Ready;
        if self.purpose == GreeterPurpose::Login {
            self.account.clear();
        }
        self.secret.clear();
        self.focus = match self.purpose {
            GreeterPurpose::Login => GreeterFocus::Account,
            GreeterPurpose::Unlock => GreeterFocus::Secret,
        };
    }

    pub fn set_unavailable(&mut self) {
        self.phase = GreeterPhase::Unavailable;
        self.secret.clear();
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
        match self.phase {
            GreeterPhase::Ready if self.purpose == GreeterPurpose::Unlock => {
                "LOCKED - SIGN IN TO UNLOCK"
            }
            GreeterPhase::Ready => "READY TO SIGN IN",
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
            && !self.account.is_empty()
            && !self.secret.is_empty()
            && self.challenge.is_some()
    }

    pub fn type_char(&mut self, character: char) -> bool {
        if !self.can_accept_input() || character.is_control() {
            return false;
        }
        match self.focus {
            GreeterFocus::Account => {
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
            GreeterFocus::Account => self.account.pop().is_some(),
            GreeterFocus::Secret => self.secret.pop().is_some(),
            _ => false,
        }
    }

    fn order(&self) -> Vec<GreeterFocus> {
        let mut order = Vec::new();
        if self.can_accept_input() {
            if self.purpose == GreeterPurpose::Login {
                order.push(GreeterFocus::Account);
            }
            order.push(GreeterFocus::Secret);
            if self.can_submit() {
                order.push(GreeterFocus::SignIn);
            }
        }
        if self.cancel_available() {
            order.push(GreeterFocus::Cancel);
        }
        if self.rescue_available && self.can_accept_input() {
            order.push(GreeterFocus::Rescue);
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

    pub fn activate(&self) -> Option<GreeterAction> {
        match self.focus {
            GreeterFocus::SignIn if self.can_submit() => Some(GreeterAction::Submit),
            GreeterFocus::Cancel if self.cancel_available() => Some(GreeterAction::Cancel),
            _ => None,
        }
    }

    /// Move the current credential out of the form for exactly one challenge.
    /// The caller must have already started the Seat authentication attempt
    /// and pass its fresh challenge.
    pub fn submit(&mut self, challenge: GreeterChallenge) -> Option<GreeterSubmission> {
        if !self.can_submit() {
            return None;
        }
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
        self.phase = GreeterPhase::Cancelled;
        self.secret.clear();
        match self.purpose {
            GreeterPurpose::Login => {
                self.account.clear();
                self.focus = GreeterFocus::Account;
            }
            GreeterPurpose::Unlock => {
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
        self.phase = GreeterPhase::Failed;
        self.secret.clear();
        self.focus = GreeterFocus::Account;
        true
    }

    pub fn complete_unavailable(&mut self, attempt_id: u64) -> bool {
        if self.phase != GreeterPhase::Authenticating || self.attempt_id != attempt_id {
            return false;
        }
        self.phase = GreeterPhase::Unavailable;
        self.secret.clear();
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
        self.secret.clear();
        self.focus = GreeterFocus::Account;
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
        // SCN-1 keeps cancel available while the login authority is working;
        // fields and sign-in stay locked until the attempt settles.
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
            (GreeterFocus::SignIn, layout.sign_in),
        ] {
            if rect.contains(x, y) {
                self.focus = focus;
                return self.activate();
            }
        }
        if let Some(rescue) = layout.rescue {
            if rescue.contains(x, y) {
                self.focus = GreeterFocus::Rescue;
            }
        }
        None
    }

    pub fn layout(&self, width: u32, height: u32) -> GreeterLayout {
        if width < MIN_WIDTH || height < MIN_HEIGHT {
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
        let field_top = status_y + 34;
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
            account,
            secret,
            sign_in,
            cancel,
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
        draw_text(
            &mut surface,
            layout.header.x + 24,
            layout.header.y + 8,
            "SEATLOOM TRUSTED LOGIN",
            1,
            0xff8f_b6ff,
        );
        let identity = format!("{} / {}", self.seat_label, self.host_label);
        draw_text(
            &mut surface,
            layout.header.x + 24,
            layout.header.y + 22,
            &identity,
            1,
            0xffc8_d4e8,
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
        let status_color = match self.phase {
            GreeterPhase::Failed => 0xffff_6b6b,
            GreeterPhase::Cancelled => 0xffff_d479,
            GreeterPhase::Unavailable | GreeterPhase::InsufficientViewport => 0xffff_9f43,
            GreeterPhase::Preparing => 0xff8f_b6ff,
            _ => 0xff7d_ffa6,
        };
        draw_text(
            &mut surface,
            layout.status.x,
            layout.status.y,
            self.status_label(),
            2,
            status_color,
        );
        if !matches!(
            self.phase,
            GreeterPhase::Preparing
                | GreeterPhase::Unavailable
                | GreeterPhase::InsufficientViewport
        ) {
            draw_field(
                &mut surface,
                layout.account,
                "ACCOUNT",
                &self.account,
                self.focus == GreeterFocus::Account,
                None,
            );
            draw_field(
                &mut surface,
                layout.secret,
                "PASSWORD",
                "",
                self.focus == GreeterFocus::Secret,
                Some(self.secret.len()),
            );
            draw_button(
                &mut surface,
                layout.sign_in,
                "SIGN IN",
                self.focus == GreeterFocus::SignIn,
                self.can_submit(),
            );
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
        let mut view = GreeterView::new("seat1", "host", true);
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
    fn tab_order_moves_forward_and_backward_and_skips_disabled_submit() {
        let mut greeter = view();
        assert_eq!(greeter.focus(), GreeterFocus::Account);
        greeter.tab(false);
        assert_eq!(greeter.focus(), GreeterFocus::Secret);
        greeter.tab(false);
        assert_eq!(greeter.focus(), GreeterFocus::Cancel);
        greeter.tab(false);
        assert_eq!(greeter.focus(), GreeterFocus::Rescue);
        greeter.tab(false);
        assert_eq!(greeter.focus(), GreeterFocus::Account);
        greeter.tab(true);
        assert_eq!(greeter.focus(), GreeterFocus::Rescue);
        greeter.tab(false);
        assert_eq!(greeter.focus(), GreeterFocus::Account);

        type_text(&mut greeter, "alice");
        greeter.tab(false);
        type_text(&mut greeter, "secret");
        greeter.tab(false);
        assert_eq!(greeter.focus(), GreeterFocus::SignIn);
    }

    #[test]
    fn failed_login_clears_the_secret_and_refocuses_the_account() {
        let mut greeter = view();
        type_text(&mut greeter, "alice");
        greeter.tab(false);
        type_text(&mut greeter, "hunter2");
        let submission = greeter
            .submit(GreeterChallenge {
                id: 8,
                generation: 4,
            })
            .expect("submit");
        assert_eq!(submission.account, "alice");
        assert_eq!(submission.secret.as_bytes(), b"hunter2");
        assert!(greeter.complete_denied(submission.attempt_id));
        assert_eq!(greeter.phase(), GreeterPhase::Failed);
        assert_eq!(greeter.focus(), GreeterFocus::Account);
        assert_eq!(greeter.secret_len(), 0);
        assert_eq!(greeter.status_label(), "LOGIN FAILED");
        let debug = format!("{greeter:?}");
        assert!(!debug.contains("hunter2"));
        assert!(!debug.contains("alice"));
    }

    #[test]
    fn cancel_invalidates_the_attempt_and_ignores_a_late_success() {
        let mut greeter = view();
        type_text(&mut greeter, "alice");
        greeter.tab(false);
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
        assert_eq!(greeter.phase(), GreeterPhase::Cancelled);
        assert_eq!(greeter.account(), "");
        assert_eq!(greeter.secret_len(), 0);
        assert_eq!(greeter.focus(), GreeterFocus::Account);
        assert_eq!(greeter.status_label(), "CANCELLED");
        assert!(!greeter.can_submit());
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
        assert_eq!(greeter.focus(), GreeterFocus::Secret);
    }

    #[test]
    fn tab_visits_only_controls_available_in_the_current_phase() {
        let mut greeter = view();
        type_text(&mut greeter, "alice");
        greeter.tab(false);
        type_text(&mut greeter, "hunter2");
        assert!(greeter
            .submit(GreeterChallenge {
                id: 1,
                generation: 1,
            })
            .is_some());
        greeter.tab(false);
        assert_eq!(greeter.focus(), GreeterFocus::Cancel);
        greeter.tab(true);
        assert_eq!(greeter.focus(), GreeterFocus::Cancel);
        assert!(greeter.complete_success(1));
        assert!(!greeter.tab(false));
        assert_eq!(greeter.phase(), GreeterPhase::Preparing);

        let mut unlock = view();
        unlock.set_purpose(GreeterPurpose::Unlock);
        unlock.set_unlock_identity("alice");
        unlock.set_rescue_available(false);
        assert_eq!(unlock.focus(), GreeterFocus::Secret);
        unlock.tab(false);
        assert_eq!(unlock.focus(), GreeterFocus::Cancel);
        unlock.tab(false);
        assert_eq!(unlock.focus(), GreeterFocus::Secret);
    }

    #[test]
    fn duplicate_submit_is_rejected_while_authenticating() {
        let mut greeter = view();
        type_text(&mut greeter, "alice");
        greeter.tab(false);
        type_text(&mut greeter, "hunter2");
        assert!(greeter
            .submit(GreeterChallenge {
                id: 1,
                generation: 1
            })
            .is_some());
        assert!(greeter
            .submit(GreeterChallenge {
                id: 2,
                generation: 2
            })
            .is_none());
        assert_eq!(greeter.attempt_id(), 1);
    }

    #[test]
    fn stale_authentication_results_do_not_change_the_form() {
        let mut greeter = view();
        type_text(&mut greeter, "alice");
        greeter.tab(false);
        type_text(&mut greeter, "hunter2");
        let submission = greeter
            .submit(GreeterChallenge {
                id: 1,
                generation: 1,
            })
            .expect("submit");
        assert!(!greeter.complete_success(submission.attempt_id + 1));
        assert!(!greeter.complete_denied(submission.attempt_id + 1));
        assert!(!greeter.complete_unavailable(submission.attempt_id + 1));
        assert_eq!(greeter.phase(), GreeterPhase::Authenticating);
    }

    #[test]
    fn authentication_success_moves_to_preparing_without_a_form() {
        let mut greeter = view();
        type_text(&mut greeter, "alice");
        greeter.tab(false);
        type_text(&mut greeter, "hunter2");
        let submission = greeter
            .submit(GreeterChallenge {
                id: 1,
                generation: 1,
            })
            .expect("submit");
        assert!(greeter.complete_success(submission.attempt_id));
        assert_eq!(greeter.phase(), GreeterPhase::Preparing);
        assert_eq!(greeter.status_label(), "PREPARING DESKTOP");
        assert!(!greeter.cancel());
    }

    #[test]
    fn unavailable_and_insufficient_viewport_never_show_a_form() {
        let mut greeter = view();
        greeter.set_unavailable();
        assert!(!greeter.type_char('a'));
        assert!(greeter.activate().is_none());
        greeter.set_insufficient_viewport();
        assert_eq!(greeter.status_label(), "DISPLAY TOO SMALL");
        assert!(!greeter.cancel());
    }

    #[test]
    fn narrow_layout_stacks_status_before_fields_and_buttons_stay_visible() {
        let greeter = view();
        let narrow = greeter.layout(480, 360);
        assert_eq!(narrow.mode, LayoutMode::Narrow);
        assert!(narrow.status.y < narrow.account.y);
        assert!(narrow.account.y < narrow.secret.y);
        assert!(narrow.cancel.y + narrow.cancel.height < 360);
        let wide = greeter.layout(1280, 720);
        assert_eq!(wide.mode, LayoutMode::Wide);
        let too_small = greeter.layout(200, 100);
        assert_eq!(too_small.mode, LayoutMode::TooSmall);
    }

    #[test]
    fn pointer_click_focuses_fields_and_activates_buttons() {
        let mut greeter = view();
        type_text(&mut greeter, "alice");
        greeter.tab(false);
        type_text(&mut greeter, "hunter2");
        let layout = greeter.layout(800, 600);
        assert_eq!(
            greeter.click(800, 600, layout.account.x + 4, layout.account.y + 4),
            None
        );
        assert_eq!(greeter.focus(), GreeterFocus::Account);
        let action = greeter.click(800, 600, layout.sign_in.x + 4, layout.sign_in.y + 4);
        assert_eq!(action, Some(GreeterAction::Submit));
        assert_eq!(greeter.focus(), GreeterFocus::SignIn);
    }

    #[test]
    fn pointer_cancel_works_while_authentication_is_in_flight() {
        let mut greeter = view();
        type_text(&mut greeter, "alice");
        greeter.tab(false);
        type_text(&mut greeter, "hunter2");
        let submission = greeter
            .submit(GreeterChallenge {
                id: 1,
                generation: 1,
            })
            .expect("submit");
        let layout = greeter.layout(800, 600);
        let action = greeter.click(800, 600, layout.cancel.x + 4, layout.cancel.y + 4);
        assert_eq!(action, Some(GreeterAction::Cancel));
        assert!(greeter.cancel());
        assert_eq!(greeter.phase(), GreeterPhase::Cancelled);
        // A late result for the cancelled attempt cannot revive the form.
        assert!(!greeter.complete_success(submission.attempt_id));
        assert_eq!(greeter.phase(), GreeterPhase::Cancelled);
    }

    #[test]
    fn rendered_surface_is_opaque_and_focus_changes_the_field_border() {
        let mut greeter = view();
        let unfocused = greeter.render(640, 480);
        assert!(unfocused
            .pixels
            .chunks_exact(4)
            .all(|pixel| pixel[3] == 0xff));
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
    fn account_and_secret_length_limits_are_enforced() {
        let mut greeter = view();
        type_text(&mut greeter, &"a".repeat(MAX_ACCOUNT));
        assert!(!greeter.type_char('b'));
        greeter.tab(false);
        type_text(&mut greeter, &"s".repeat(MAX_SECRET));
        assert!(!greeter.type_char('t'));
        assert_eq!(greeter.account().len(), MAX_ACCOUNT);
        assert_eq!(greeter.secret_len(), MAX_SECRET);
    }

    #[test]
    fn secret_text_is_masked_in_the_rendered_form() {
        let mut first = view();
        type_text(&mut first, "alice");
        first.tab(false);
        type_text(&mut first, "hunter2");
        let mut second = view();
        type_text(&mut second, "alice");
        second.tab(false);
        type_text(&mut second, "abcdefg");
        assert_eq!(first.secret_len(), 7);
        assert_eq!(second.secret_len(), 7);
        let first_surface = first.render(640, 480);
        let second_surface = second.render(640, 480);
        // Equal-length secrets must render identically. A renderer that drew
        // the plaintext would make these buffers differ.
        assert_eq!(first_surface.pixels, second_surface.pixels);
        let layout = first.layout(640, 480);
        let stride = first_surface.stride as usize;
        let start = layout.secret.y as usize * stride + layout.secret.x as usize * 4;
        let end = (layout.secret.y + layout.secret.height) as usize * stride
            + (layout.secret.x + layout.secret.width) as usize * 4;
        let field = &first_surface.pixels[start..end];
        assert!(
            field
                .chunks_exact(4)
                .any(|pixel| pixel[..3] == [0xff, 0xff, 0xff]),
            "the masked value must draw visible text"
        );
        let mut shorter = view();
        type_text(&mut shorter, "alice");
        shorter.tab(false);
        type_text(&mut shorter, "hunter");
        assert_ne!(first_surface.pixels, shorter.render(640, 480).pixels);
    }
}

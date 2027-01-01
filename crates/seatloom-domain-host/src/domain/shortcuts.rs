//! Ordinary shortcut registration and keyboard arbitration for the domain
//! desktop (C-36).
//!
//! Shell and Settings submit ordinary registration intents to this login
//! compositor entry; it is their only receiver and rejector. The system
//! reserved set arrives with the current-seat control view and is never
//! accepted as an ordinary registration. Matched sequences are consumed and
//! reported to their approved owner; unmatched keys go only to the current
//! legal keyboard focus.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{
    Authority, ConsumerContext, ConsumerLogin, ConsumerRole, ControlError, DomainDesktop,
    DomainError, LayoutIntent, SceneRevision, ShellIntent, ShortcutRegistrationId, SubjectId,
    WindowId,
};

pub const MAX_SHORTCUT_PURPOSE_LEN: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct KeySymbol(pub u32);

#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct KeyModifiers {
    pub control: bool,
    pub alt: bool,
    pub shift: bool,
    pub super_key: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct KeyChord {
    pub modifiers: KeyModifiers,
    pub key: KeySymbol,
}

impl KeyChord {
    pub fn new(modifiers: KeyModifiers, key: KeySymbol) -> Self {
        KeyChord { modifiers, key }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct KeySequence {
    pub chords: Vec<KeyChord>,
}

impl KeySequence {
    pub fn new(chords: impl IntoIterator<Item = KeyChord>) -> Self {
        KeySequence {
            chords: chords.into_iter().collect(),
        }
    }

    pub fn single(chord: KeyChord) -> Self {
        KeySequence {
            chords: vec![chord],
        }
    }

    fn conflicts_with(&self, other: &KeySequence) -> bool {
        self.chords.starts_with(&other.chords) || other.chords.starts_with(&self.chords)
    }
}

/// Owner a shortcut activation is reported back to. The subject is the
/// approved consumer subject; the role records which consumer entry approved
/// the registration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShortcutOwner {
    pub role: ConsumerRole,
    pub subject: SubjectId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ShortcutAction {
    /// An action owned by the registering consumer; it stays authorized while
    /// the owner's consumer lease, role and scope are current.
    Consumer,
    /// A domain intent whose target must still be in the owner's scope and be
    /// legal when the shortcut fires.
    ShellIntent { intent: ShellIntent },
}

/// The current-seat control view published by Seatloom through
/// `libseatloom`: the reserved set, its generation and the bound Seat route
/// and keymap generations arrive together.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReservedSetControlView {
    pub seat: u64,
    pub reserved_set_generation: u64,
    pub route_generation: u64,
    pub keymap_generation: u64,
    pub reserved_combinations: Vec<KeySequence>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShortcutRegistrationRequest {
    pub sequence: KeySequence,
    pub purpose: String,
    pub action: ShortcutAction,
    /// Monotonic deadline of the registration in the caller's clock unit.
    pub expires_at: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShortcutApproval {
    /// The compositor approved the keymap, purpose, conflict and expiry of
    /// this registration; rejections are returned as errors instead.
    Approved,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShortcutRegistrationReceipt {
    pub registration_id: ShortcutRegistrationId,
    pub owner: ShortcutOwner,
    pub seat: u64,
    pub sequence: KeySequence,
    pub purpose: String,
    pub action: ShortcutAction,
    pub approval: ShortcutApproval,
    pub keymap_generation: u64,
    pub registration_generation: u64,
    pub route_generation: u64,
    pub reserved_set_generation: u64,
    pub expires_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShortcutActivation {
    pub registration_id: ShortcutRegistrationId,
    pub owner: ShortcutOwner,
    pub seat: u64,
    pub sequence: KeySequence,
    pub purpose: String,
    pub action: ShortcutAction,
    pub keymap_generation: u64,
    pub registration_generation: u64,
    pub reserved_set_generation: u64,
    pub scene_revision: SceneRevision,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyDelivery {
    pub target: WindowId,
    pub chord: KeyChord,
    pub pressed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyDispatch {
    pub deliveries: Vec<KeyDelivery>,
    pub activation: Option<ShortcutActivation>,
    pub consumed: bool,
    pub revision: SceneRevision,
}

struct ShortcutRecord {
    id: ShortcutRegistrationId,
    ctx: ConsumerContext,
    sequence: KeySequence,
    purpose: String,
    action: ShortcutAction,
    seat: u64,
    keymap_generation: u64,
    registration_generation: u64,
    expires_at: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PressOwner {
    Focus(WindowId),
    Consumed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PressedKey {
    chord: KeyChord,
    owner: PressOwner,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PendingPrefix {
    chords: Vec<KeyChord>,
    events: Vec<PendingKeyEvent>,
    focus: Option<WindowId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingKeyEvent {
    chord: KeyChord,
    pressed: bool,
}

enum SequenceMatch {
    ExactReserved,
    ExactRecords(Vec<usize>),
    Prefix,
    None,
}

pub(crate) struct ShortcutState {
    registrations: Vec<ShortcutRecord>,
    pending: Option<PendingPrefix>,
    pressed: BTreeMap<KeySymbol, PressedKey>,
    control_view: Option<ReservedSetControlView>,
    control_view_read: bool,
    keymap_generation: u64,
    route_generation: u64,
    registration_generation: u64,
}

impl ShortcutState {
    pub(super) fn new() -> Self {
        ShortcutState {
            registrations: Vec::new(),
            pending: None,
            pressed: BTreeMap::new(),
            control_view: None,
            control_view_read: false,
            keymap_generation: 0,
            route_generation: 0,
            registration_generation: 0,
        }
    }

    pub(super) fn on_authority_changed(&mut self) {
        self.cancel_pending();
    }

    pub(super) fn on_focus_changed(&mut self) {
        self.cancel_pending();
    }

    pub(super) fn reset_for_login_change(&mut self) {
        self.control_view = None;
        self.seal_registrations();
    }

    pub(super) fn reset_for_generation_change(&mut self) {
        self.seal_registrations();
    }

    fn seal_registrations(&mut self) {
        self.registrations.clear();
        self.registration_generation += 1;
        self.cancel_pending();
        self.pressed.clear();
        self.control_view_read = false;
    }

    fn cancel_pending(&mut self) {
        let Some(pending) = self.pending.take() else {
            return;
        };
        for chord in pending.chords {
            if let Some(entry) = self.pressed.get_mut(&chord.key) {
                entry.owner = PressOwner::Consumed;
            }
        }
    }

    fn prune_expired(&mut self, now: u64) {
        self.registrations.retain(|record| now < record.expires_at);
    }
}

impl DomainDesktop {
    pub fn keymap_generation(&self) -> u64 {
        self.shortcuts.keymap_generation
    }

    pub fn seat_input_route_generation(&self) -> u64 {
        self.shortcuts.route_generation
    }

    pub fn publish_reserved_control_view(
        &mut self,
        view: ReservedSetControlView,
        authority: Authority,
    ) -> Result<(), DomainError> {
        if authority != Authority::TrustedHost {
            return Err(DomainError::NotAuthorized);
        }
        if view
            .reserved_combinations
            .iter()
            .any(|combination| combination.chords.is_empty())
        {
            return Err(DomainError::InvalidControlView);
        }
        if self.shortcut_seat() != Some(view.seat) {
            return Err(DomainError::InvalidControlView);
        }
        if self.shortcuts.control_view.as_ref().is_some_and(|current| {
            current.seat == view.seat
                && view.reserved_set_generation <= current.reserved_set_generation
        }) {
            return Err(DomainError::StaleControlView);
        }
        self.shortcuts.control_view = Some(view);
        self.shortcuts.control_view_read = false;
        self.shortcuts.cancel_pending();
        Ok(())
    }

    pub fn read_reserved_control_view(&mut self) -> Option<ReservedSetControlView> {
        let view = self.shortcuts.control_view.clone()?;
        self.shortcuts.control_view_read = true;
        Some(view)
    }

    pub fn set_keymap_generation(
        &mut self,
        generation: u64,
        authority: Authority,
    ) -> Result<(), DomainError> {
        if authority != Authority::TrustedHost {
            return Err(DomainError::NotAuthorized);
        }
        if self.shortcuts.keymap_generation == generation {
            return Ok(());
        }
        self.shortcuts.keymap_generation = generation;
        self.shortcuts.reset_for_generation_change();
        self.touch_projection();
        Ok(())
    }

    pub fn set_seat_input_route_generation(
        &mut self,
        generation: u64,
        authority: Authority,
    ) -> Result<(), DomainError> {
        if authority != Authority::TrustedHost {
            return Err(DomainError::NotAuthorized);
        }
        if self.shortcuts.route_generation == generation {
            return Ok(());
        }
        self.shortcuts.route_generation = generation;
        self.shortcuts.reset_for_generation_change();
        self.touch_projection();
        Ok(())
    }

    fn shortcut_seat(&self) -> Option<u64> {
        self.consumer_login().map(|login: ConsumerLogin| login.seat)
    }

    fn bound_reserved_view(&self) -> Option<&ReservedSetControlView> {
        let view = self.shortcuts.control_view.as_ref()?;
        let seat = self.consumer_login()?.seat;
        if view.seat != seat
            || view.route_generation != self.shortcuts.route_generation
            || view.keymap_generation != self.shortcuts.keymap_generation
        {
            return None;
        }
        Some(view)
    }

    fn current_reserved_view(&self) -> Option<&ReservedSetControlView> {
        // An unread view may still protect reserved combinations fail-closed,
        // but only a read current view may authorize ordinary registrations.
        if !self.shortcuts.control_view_read {
            return None;
        }
        self.bound_reserved_view()
    }

    fn validate_shortcut_action(
        &self,
        ctx: &ConsumerContext,
        action: &ShortcutAction,
    ) -> Result<(), ControlError> {
        match action {
            ShortcutAction::Consumer => Ok(()),
            ShortcutAction::ShellIntent { intent } => {
                if ctx.role != ConsumerRole::Shell {
                    return Err(ControlError::NotAuthorized);
                }
                match intent {
                    ShellIntent::ActivateWindow { window } => {
                        self.check_window_identity(*window)?;
                        if !self.windows.contains_key(window) || !self.is_legal_window(*window) {
                            return Err(ControlError::InvalidRequest);
                        }
                        if !self.scope_covers_window(ctx, *window) {
                            return Err(ControlError::OutOfScope);
                        }
                    }
                    ShellIntent::SwitchWorkspace { workspace } => {
                        self.check_workspace_identity(*workspace)?;
                        if !self.workspaces.contains_key(workspace) {
                            return Err(ControlError::InvalidRequest);
                        }
                        if !self.scope_covers_workspace(ctx, *workspace) {
                            return Err(ControlError::OutOfScope);
                        }
                    }
                    ShellIntent::SetLayout { window, layout } => {
                        self.check_window_identity(*window)?;
                        if !self.windows.contains_key(window) {
                            return Err(ControlError::InvalidRequest);
                        }
                        if !self.scope_covers_window(ctx, *window) {
                            return Err(ControlError::OutOfScope);
                        }
                        if let LayoutIntent::MoveToWorkspace(workspace) = layout {
                            self.check_workspace_identity(*workspace)?;
                            if !self.workspaces.contains_key(workspace) {
                                return Err(ControlError::InvalidRequest);
                            }
                            if !self
                                .window_tree(*window)
                                .into_iter()
                                .all(|candidate| self.scope_covers_window(ctx, candidate))
                            {
                                return Err(ControlError::OutOfScope);
                            }
                            if !self.scope_covers_workspace(ctx, *workspace) {
                                return Err(ControlError::OutOfScope);
                            }
                        }
                    }
                }
                Ok(())
            }
        }
    }

    fn shortcut_action_authorized(&self, ctx: &ConsumerContext, action: &ShortcutAction) -> bool {
        match action {
            ShortcutAction::Consumer => true,
            ShortcutAction::ShellIntent { intent } => {
                if ctx.role != ConsumerRole::Shell {
                    return false;
                }
                match intent {
                    ShellIntent::ActivateWindow { window } => {
                        self.scope_covers_window(ctx, *window) && self.is_legal_window(*window)
                    }
                    ShellIntent::SwitchWorkspace { workspace } => {
                        self.scope_covers_workspace(ctx, *workspace)
                            && self.workspaces.contains_key(workspace)
                    }
                    ShellIntent::SetLayout { window, layout } => {
                        if !self.scope_covers_window(ctx, *window)
                            || !self.windows.contains_key(window)
                        {
                            return false;
                        }
                        match layout {
                            LayoutIntent::MoveToWorkspace(workspace) => {
                                self.scope_covers_workspace(ctx, *workspace)
                                    && self.workspaces.contains_key(workspace)
                                    && self
                                        .window_tree(*window)
                                        .into_iter()
                                        .all(|candidate| self.scope_covers_window(ctx, candidate))
                            }
                            _ => true,
                        }
                    }
                }
            }
        }
    }

    pub fn submit_shortcut_registration(
        &mut self,
        ctx: &ConsumerContext,
        request: &ShortcutRegistrationRequest,
        now: u64,
    ) -> Result<ShortcutRegistrationReceipt, ControlError> {
        self.validate_consumer(ctx)?;
        if request.sequence.chords.is_empty()
            || request.purpose.trim().is_empty()
            || request.purpose.len() > MAX_SHORTCUT_PURPOSE_LEN
        {
            return Err(ControlError::InvalidShortcut);
        }
        if now >= request.expires_at {
            return Err(ControlError::ShortcutExpired);
        }
        self.validate_shortcut_action(ctx, &request.action)?;
        let Some(view) = self.current_reserved_view().cloned() else {
            return Err(ControlError::StaleReservedSet);
        };
        if view
            .reserved_combinations
            .iter()
            .any(|reserved| reserved.conflicts_with(&request.sequence))
        {
            return Err(ControlError::SystemReservedCombination);
        }
        let Some(seat) = self.shortcut_seat() else {
            return Err(ControlError::NotAuthorized);
        };
        self.shortcuts.prune_expired(now);
        let keymap_generation = self.shortcuts.keymap_generation;
        let registration_generation = self.shortcuts.registration_generation;
        let conflicts = self.shortcuts.registrations.iter().any(|record| {
            record.seat == seat
                && record.keymap_generation == keymap_generation
                && record.registration_generation == registration_generation
                && record.sequence.conflicts_with(&request.sequence)
                && self.validate_consumer(&record.ctx).is_ok()
                && self.shortcut_action_authorized(&record.ctx, &record.action)
        });
        if conflicts {
            return Err(ControlError::ShortcutConflict);
        }
        let registration_id = ShortcutRegistrationId {
            domain: self.domain,
            host_generation: self.host_generation,
            serial: self.allocate_serial(),
        };
        let owner = ShortcutOwner {
            role: ctx.role,
            subject: ctx.subject,
        };
        let receipt = ShortcutRegistrationReceipt {
            registration_id,
            owner,
            seat,
            sequence: request.sequence.clone(),
            purpose: request.purpose.clone(),
            action: request.action.clone(),
            approval: ShortcutApproval::Approved,
            keymap_generation,
            registration_generation,
            route_generation: self.shortcuts.route_generation,
            reserved_set_generation: view.reserved_set_generation,
            expires_at: request.expires_at,
        };
        self.shortcuts.registrations.push(ShortcutRecord {
            id: registration_id,
            ctx: *ctx,
            sequence: request.sequence.clone(),
            purpose: request.purpose.clone(),
            action: request.action.clone(),
            seat,
            keymap_generation,
            registration_generation,
            expires_at: request.expires_at,
        });
        Ok(receipt)
    }

    fn classify_shortcut_sequence(&self, chords: &[KeyChord], now: u64) -> SequenceMatch {
        let Some(seat) = self.shortcut_seat() else {
            return SequenceMatch::None;
        };
        let view = self.current_reserved_view();
        let mut exact_records = Vec::new();
        let mut prefix = false;
        // Ordinary registrations cannot consume input until the current
        // control view has been read; reserved matching below stays active
        // so system-reserved combinations never route to focus.
        if let Some(view) = view {
            for (index, record) in self.shortcuts.registrations.iter().enumerate() {
                if record.seat != seat
                    || record.keymap_generation != self.shortcuts.keymap_generation
                    || record.registration_generation != self.shortcuts.registration_generation
                    || now >= record.expires_at
                {
                    continue;
                }
                if self.validate_consumer(&record.ctx).is_err()
                    || !self.shortcut_action_authorized(&record.ctx, &record.action)
                {
                    continue;
                }
                if view
                    .reserved_combinations
                    .iter()
                    .any(|reserved| reserved.conflicts_with(&record.sequence))
                {
                    continue;
                }
                if record.sequence.chords.as_slice() == chords {
                    exact_records.push(index);
                } else if record.sequence.chords.len() > chords.len()
                    && record.sequence.chords.starts_with(chords)
                {
                    prefix = true;
                }
            }
        }
        let mut exact_reserved = false;
        if let Some(view) = self.bound_reserved_view() {
            for reserved in &view.reserved_combinations {
                if reserved.chords.as_slice() == chords {
                    exact_reserved = true;
                } else if reserved.chords.len() > chords.len()
                    && reserved.chords.starts_with(chords)
                {
                    prefix = true;
                }
            }
        }
        if exact_reserved {
            SequenceMatch::ExactReserved
        } else if !exact_records.is_empty() {
            SequenceMatch::ExactRecords(exact_records)
        } else if prefix {
            SequenceMatch::Prefix
        } else {
            SequenceMatch::None
        }
    }

    fn select_activation(&self, indices: &[usize], now: u64) -> Option<ShortcutActivation> {
        let view = self.current_reserved_view()?;
        let seat = self.shortcut_seat()?;
        for &index in indices {
            let record = &self.shortcuts.registrations[index];
            if record.seat != seat
                || record.keymap_generation != self.shortcuts.keymap_generation
                || record.registration_generation != self.shortcuts.registration_generation
                || now >= record.expires_at
            {
                continue;
            }
            if self.validate_consumer(&record.ctx).is_err() {
                continue;
            }
            if view
                .reserved_combinations
                .iter()
                .any(|reserved| reserved.conflicts_with(&record.sequence))
            {
                continue;
            }
            if !self.shortcut_action_authorized(&record.ctx, &record.action) {
                continue;
            }
            return Some(ShortcutActivation {
                registration_id: record.id,
                owner: ShortcutOwner {
                    role: record.ctx.role,
                    subject: record.ctx.subject,
                },
                seat: record.seat,
                sequence: record.sequence.clone(),
                purpose: record.purpose.clone(),
                action: record.action.clone(),
                keymap_generation: record.keymap_generation,
                registration_generation: record.registration_generation,
                reserved_set_generation: view.reserved_set_generation,
                scene_revision: self.scene_revision(),
            });
        }
        None
    }

    fn deliver_key(
        &self,
        chord: KeyChord,
        pressed: bool,
        deliveries: &mut Vec<KeyDelivery>,
    ) -> PressOwner {
        let Some(target) = self.keyboard_target() else {
            return PressOwner::Consumed;
        };
        deliveries.push(KeyDelivery {
            target,
            chord,
            pressed,
        });
        PressOwner::Focus(target)
    }

    fn consume_key(&mut self, chord: KeyChord, pending: Option<PendingPrefix>) {
        self.shortcuts.pending = pending;
        self.shortcuts.pressed.insert(
            chord.key,
            PressedKey {
                chord,
                owner: PressOwner::Consumed,
            },
        );
    }

    fn flush_pending_prefix(&mut self, deliveries: &mut Vec<KeyDelivery>) {
        let Some(pending) = self.shortcuts.pending.take() else {
            return;
        };
        let Some(target) = self.keyboard_target() else {
            return;
        };
        if pending.focus != Some(target) {
            return;
        }
        for event in pending.events {
            deliveries.push(KeyDelivery {
                target,
                chord: event.chord,
                pressed: event.pressed,
            });
            if event.pressed {
                if let Some(entry) = self.shortcuts.pressed.get_mut(&event.chord.key) {
                    entry.owner = PressOwner::Focus(target);
                }
            }
        }
    }

    fn dispatch_ordinary_press(&mut self, chord: KeyChord, deliveries: &mut Vec<KeyDelivery>) {
        let owner = self.deliver_key(chord, true, deliveries);
        self.shortcuts
            .pressed
            .insert(chord.key, PressedKey { chord, owner });
    }

    fn dispatch_fresh_press(
        &mut self,
        chord: KeyChord,
        now: u64,
        deliveries: &mut Vec<KeyDelivery>,
        activation: &mut Option<ShortcutActivation>,
        consumed: &mut bool,
    ) {
        match self.classify_shortcut_sequence(&[chord], now) {
            SequenceMatch::ExactReserved => {
                self.consume_key(chord, None);
                *consumed = true;
            }
            SequenceMatch::ExactRecords(indices) => {
                if let Some(found) = self.select_activation(&indices, now) {
                    *activation = Some(found);
                    self.consume_key(chord, None);
                    *consumed = true;
                } else {
                    self.dispatch_ordinary_press(chord, deliveries);
                }
            }
            SequenceMatch::Prefix => {
                let pending = PendingPrefix {
                    chords: vec![chord],
                    events: vec![PendingKeyEvent {
                        chord,
                        pressed: true,
                    }],
                    focus: self.keyboard_target(),
                };
                self.consume_key(chord, Some(pending));
                *consumed = true;
            }
            SequenceMatch::None => {
                self.dispatch_ordinary_press(chord, deliveries);
                *consumed = false;
            }
        }
    }

    pub fn keyboard_press(&mut self, chord: KeyChord, now: u64) -> KeyDispatch {
        self.shortcuts.prune_expired(now);
        let mut deliveries = Vec::new();
        let mut activation = None;
        let mut consumed = false;

        if let Some(pending) = self.shortcuts.pending.clone() {
            let mut attempt = pending.chords.clone();
            attempt.push(chord);
            match self.classify_shortcut_sequence(&attempt, now) {
                SequenceMatch::ExactReserved => {
                    self.consume_key(chord, None);
                    consumed = true;
                }
                SequenceMatch::ExactRecords(indices) => {
                    if let Some(found) = self.select_activation(&indices, now) {
                        activation = Some(found);
                        self.consume_key(chord, None);
                        consumed = true;
                    } else {
                        self.flush_pending_prefix(&mut deliveries);
                        self.dispatch_fresh_press(
                            chord,
                            now,
                            &mut deliveries,
                            &mut activation,
                            &mut consumed,
                        );
                    }
                }
                SequenceMatch::Prefix => {
                    let mut events = pending.events;
                    events.push(PendingKeyEvent {
                        chord,
                        pressed: true,
                    });
                    let pending = PendingPrefix {
                        chords: attempt,
                        events,
                        focus: pending.focus,
                    };
                    self.consume_key(chord, Some(pending));
                    consumed = true;
                }
                SequenceMatch::None => {
                    self.flush_pending_prefix(&mut deliveries);
                    self.dispatch_fresh_press(
                        chord,
                        now,
                        &mut deliveries,
                        &mut activation,
                        &mut consumed,
                    );
                }
            }
        } else {
            self.dispatch_fresh_press(chord, now, &mut deliveries, &mut activation, &mut consumed);
        }

        KeyDispatch {
            deliveries,
            activation,
            consumed,
            revision: self.scene_revision(),
        }
    }

    pub fn keyboard_release(&mut self, key: KeySymbol) -> KeyDispatch {
        let mut deliveries = Vec::new();
        if let Some(entry) = self.shortcuts.pressed.remove(&key) {
            if let Some(pending) = self.shortcuts.pending.as_mut() {
                let active_pending_press = pending
                    .events
                    .iter()
                    .rev()
                    .find(|event| event.chord.key == key)
                    .is_some_and(|event| event.pressed);
                if active_pending_press {
                    pending.events.push(PendingKeyEvent {
                        chord: entry.chord,
                        pressed: false,
                    });
                    return KeyDispatch {
                        consumed: true,
                        deliveries,
                        activation: None,
                        revision: self.scene_revision(),
                    };
                }
            }
            if let PressOwner::Focus(target) = entry.owner {
                if self.keyboard_target() == Some(target) {
                    deliveries.push(KeyDelivery {
                        target,
                        chord: entry.chord,
                        pressed: false,
                    });
                }
            }
        }
        KeyDispatch {
            consumed: deliveries.is_empty(),
            deliveries,
            activation: None,
            revision: self.scene_revision(),
        }
    }
}

#[cfg(test)]
mod tests;

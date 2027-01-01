use super::*;
use crate::domain::{
    Authority, BufferInfo, ClientId, ConsumerContext, ConsumerRole, DomainDesktop, DomainError,
    LayoutIntent, ScopeId, ScopeRange, ShellIntent, WindowId, WindowRole,
};
use crate::generation::HostGeneration;
use crate::geometry::Rect;

fn generation() -> HostGeneration {
    HostGeneration::from_bytes([5u8; 16]).unwrap()
}

fn desktop() -> DomainDesktop {
    let mut desktop = DomainDesktop::new(11, generation());
    desktop.configure_consumer_login(1, 1, 1);
    desktop
}

struct WaylandNode {
    client: ClientId,
    window: WindowId,
}

fn map_wayland_node(desktop: &mut DomainDesktop, geometry: Rect) -> WaylandNode {
    let client = desktop.admit_wayland_client();
    let surface = desktop.create_surface(client).unwrap();
    let window = desktop
        .create_window(
            surface,
            WindowRole::Toplevel,
            None,
            Some("app".to_string()),
            Authority::TrustedHost,
        )
        .unwrap();
    desktop.ack_window_configure(window).unwrap();
    desktop
        .attach_buffer(
            surface,
            Some(BufferInfo {
                width: geometry.width as u32,
                height: geometry.height as u32,
            }),
        )
        .unwrap();
    desktop.commit_surface(surface).unwrap();
    desktop
        .place_window(window, geometry, Authority::TrustedHost)
        .unwrap();
    WaylandNode { client, window }
}

fn wayland_window(desktop: &mut DomainDesktop, geometry: Rect) -> WindowId {
    map_wayland_node(desktop, geometry).window
}

fn map_wayland_popup(
    desktop: &mut DomainDesktop,
    parent: &WaylandNode,
    geometry: Rect,
) -> WindowId {
    let surface = desktop.create_surface(parent.client).unwrap();
    let window = desktop
        .create_window(
            surface,
            WindowRole::Popup,
            Some(parent.window),
            Some("popup".to_string()),
            Authority::TrustedHost,
        )
        .unwrap();
    desktop.ack_window_configure(window).unwrap();
    desktop
        .attach_buffer(
            surface,
            Some(BufferInfo {
                width: geometry.width as u32,
                height: geometry.height as u32,
            }),
        )
        .unwrap();
    desktop.commit_surface(surface).unwrap();
    desktop
        .place_window(window, geometry, Authority::TrustedHost)
        .unwrap();
    window
}

fn context(
    desktop: &DomainDesktop,
    role: ConsumerRole,
    connection: u64,
    subject: SubjectId,
    scope: ScopeId,
) -> ConsumerContext {
    let login = desktop.consumer_login().unwrap();
    ConsumerContext {
        role,
        login_instance: login.login_instance,
        login_generation: login.login_generation,
        domain: desktop.domain(),
        host_generation: desktop.host_generation(),
        seat: login.seat,
        connection,
        subject,
        scope,
    }
}

struct Consumers {
    shell: ConsumerContext,
    settings: ConsumerContext,
}

fn bind_consumers(desktop: &mut DomainDesktop, window: WindowId) -> Consumers {
    let shell_subject = desktop.register_subject();
    let shell_scope = desktop
        .grant_scope(shell_subject, ScopeRange::new().with_window(window))
        .unwrap();
    let shell = context(desktop, ConsumerRole::Shell, 1, shell_subject, shell_scope);
    desktop.bind_consumer(&shell).unwrap();
    let settings_subject = desktop.register_subject();
    let settings_scope = desktop
        .grant_scope(settings_subject, ScopeRange::new().with_window(window))
        .unwrap();
    let settings = context(
        desktop,
        ConsumerRole::Settings,
        2,
        settings_subject,
        settings_scope,
    );
    desktop.bind_consumer(&settings).unwrap();
    Consumers { shell, settings }
}

fn setup() -> (DomainDesktop, WindowId, Consumers) {
    let mut desktop = desktop();
    let window = wayland_window(&mut desktop, Rect::new(0, 0, 200, 200));
    desktop
        .set_keyboard_focus(Some(window), Authority::TrustedHost)
        .unwrap();
    let consumers = bind_consumers(&mut desktop, window);
    (desktop, window, consumers)
}

fn plain(code: u32) -> KeyChord {
    KeyChord::new(KeyModifiers::default(), KeySymbol(code))
}

fn super_chord(code: u32) -> KeyChord {
    KeyChord::new(
        KeyModifiers {
            super_key: true,
            ..KeyModifiers::default()
        },
        KeySymbol(code),
    )
}

fn seq(chords: &[KeyChord]) -> KeySequence {
    KeySequence::new(chords.iter().copied())
}

fn request(
    sequence: KeySequence,
    purpose: &str,
    action: ShortcutAction,
    expires_at: u64,
) -> ShortcutRegistrationRequest {
    ShortcutRegistrationRequest {
        sequence,
        purpose: purpose.to_string(),
        action,
        expires_at,
    }
}

fn publish_view(
    desktop: &mut DomainDesktop,
    reserved_set_generation: u64,
    reserved_combinations: Vec<KeySequence>,
) -> ReservedSetControlView {
    let view = ReservedSetControlView {
        seat: desktop.consumer_login().unwrap().seat,
        reserved_set_generation,
        route_generation: desktop.seat_input_route_generation(),
        keymap_generation: desktop.keymap_generation(),
        reserved_combinations,
    };
    desktop
        .publish_reserved_control_view(view.clone(), Authority::TrustedHost)
        .unwrap();
    view
}

fn open_view(
    desktop: &mut DomainDesktop,
    reserved_set_generation: u64,
    reserved_combinations: Vec<KeySequence>,
) -> ReservedSetControlView {
    let view = publish_view(desktop, reserved_set_generation, reserved_combinations);
    assert_eq!(desktop.read_reserved_control_view(), Some(view.clone()));
    view
}

#[test]
fn approved_registration_consumes_matched_sequence_and_reports_to_owner() {
    let (mut desktop, _window, consumers) = setup();
    open_view(&mut desktop, 9, vec![]);
    let shortcut = seq(&[super_chord(1)]);
    let receipt = desktop
        .submit_shortcut_registration(
            &consumers.shell,
            &request(shortcut.clone(), "launcher", ShortcutAction::Consumer, 1000),
            10,
        )
        .unwrap();
    assert_eq!(
        receipt.owner,
        ShortcutOwner {
            role: ConsumerRole::Shell,
            subject: consumers.shell.subject,
        }
    );
    assert_eq!(receipt.approval, ShortcutApproval::Approved);
    assert_eq!(receipt.seat, 1);
    assert_eq!(receipt.reserved_set_generation, 9);
    assert_eq!(receipt.keymap_generation, desktop.keymap_generation());
    assert_eq!(receipt.registration_generation, 1);

    let press = desktop.keyboard_press(super_chord(1), 11);
    assert!(press.consumed);
    assert!(press.deliveries.is_empty());
    let activation = press.activation.expect("approved shortcut fires");
    assert_eq!(activation.registration_id, receipt.registration_id);
    assert_eq!(activation.owner, receipt.owner);
    assert_eq!(activation.sequence, shortcut);
    assert_eq!(activation.purpose, "launcher");
    assert_eq!(activation.reserved_set_generation, 9);
    assert_eq!(activation.scene_revision, desktop.scene_revision());
    assert_eq!(activation.registration_id.domain, desktop.domain());
}

#[test]
fn system_reserved_combination_is_rejected_and_never_delivered_to_focus() {
    let (mut desktop, _window, consumers) = setup();
    let reserved_chord = super_chord(9);
    let reserved_sequence = seq(&[plain(1), plain(2)]);
    open_view(
        &mut desktop,
        3,
        vec![KeySequence::single(reserved_chord), reserved_sequence],
    );

    let error = desktop
        .submit_shortcut_registration(
            &consumers.shell,
            &request(
                KeySequence::single(reserved_chord),
                "launcher",
                ShortcutAction::Consumer,
                100,
            ),
            10,
        )
        .unwrap_err();
    assert_eq!(error, ControlError::SystemReservedCombination);
    assert_eq!(error.to_string(), "system_reserved_combination");

    let prefix = desktop
        .submit_shortcut_registration(
            &consumers.settings,
            &request(seq(&[plain(1)]), "prefix", ShortcutAction::Consumer, 100),
            10,
        )
        .unwrap_err();
    assert_eq!(prefix, ControlError::SystemReservedCombination);

    let extension = desktop
        .submit_shortcut_registration(
            &consumers.settings,
            &request(
                seq(&[plain(1), plain(2), plain(3)]),
                "extension",
                ShortcutAction::Consumer,
                100,
            ),
            10,
        )
        .unwrap_err();
    assert_eq!(extension, ControlError::SystemReservedCombination);

    let press = desktop.keyboard_press(reserved_chord, 12);
    assert!(press.consumed);
    assert!(press.deliveries.is_empty());
    assert!(press.activation.is_none());
}

#[test]
fn registration_requires_current_read_control_view() {
    let (mut desktop, _window, consumers) = setup();
    let shortcut = seq(&[super_chord(1)]);
    let first = desktop
        .submit_shortcut_registration(
            &consumers.shell,
            &request(shortcut.clone(), "launcher", ShortcutAction::Consumer, 100),
            5,
        )
        .unwrap_err();
    assert_eq!(first, ControlError::StaleReservedSet);
    assert_eq!(first.to_string(), "stale_reserved_set");

    let view9 = publish_view(&mut desktop, 9, vec![]);
    let unread = desktop
        .submit_shortcut_registration(
            &consumers.shell,
            &request(shortcut.clone(), "launcher", ShortcutAction::Consumer, 100),
            5,
        )
        .unwrap_err();
    assert_eq!(unread, ControlError::StaleReservedSet);
    assert_eq!(desktop.read_reserved_control_view(), Some(view9));
    assert!(desktop
        .submit_shortcut_registration(
            &consumers.shell,
            &request(shortcut, "launcher", ShortcutAction::Consumer, 100),
            5,
        )
        .is_ok());

    let view10 = publish_view(&mut desktop, 10, vec![seq(&[super_chord(2)])]);
    let stale_after_policy_change = desktop
        .submit_shortcut_registration(
            &consumers.settings,
            &request(
                seq(&[super_chord(3)]),
                "other",
                ShortcutAction::Consumer,
                100,
            ),
            5,
        )
        .unwrap_err();
    assert_eq!(stale_after_policy_change, ControlError::StaleReservedSet);
    assert_eq!(desktop.read_reserved_control_view(), Some(view10));
    let reserved = desktop
        .submit_shortcut_registration(
            &consumers.settings,
            &request(
                seq(&[super_chord(2)]),
                "new reserved",
                ShortcutAction::Consumer,
                100,
            ),
            5,
        )
        .unwrap_err();
    assert_eq!(reserved, ControlError::SystemReservedCombination);
    assert!(desktop
        .submit_shortcut_registration(
            &consumers.settings,
            &request(
                seq(&[super_chord(3)]),
                "other",
                ShortcutAction::Consumer,
                100,
            ),
            5,
        )
        .is_ok());
}

#[test]
fn generation_changes_invalidate_control_view_until_reread() {
    let (mut desktop, _window, consumers) = setup();
    let shortcut = seq(&[super_chord(1)]);
    open_view(&mut desktop, 4, vec![]);

    desktop
        .set_keymap_generation(2, Authority::TrustedHost)
        .unwrap();
    let stale_keymap = desktop
        .submit_shortcut_registration(
            &consumers.shell,
            &request(shortcut.clone(), "launcher", ShortcutAction::Consumer, 100),
            5,
        )
        .unwrap_err();
    assert_eq!(stale_keymap, ControlError::StaleReservedSet);
    let view_on_keymap = publish_view(&mut desktop, 5, vec![]);
    assert_eq!(view_on_keymap.keymap_generation, 2);
    assert_eq!(desktop.read_reserved_control_view(), Some(view_on_keymap));
    assert!(desktop
        .submit_shortcut_registration(
            &consumers.shell,
            &request(shortcut.clone(), "launcher", ShortcutAction::Consumer, 100),
            5,
        )
        .is_ok());

    desktop
        .set_seat_input_route_generation(7, Authority::TrustedHost)
        .unwrap();
    let stale_route = desktop
        .submit_shortcut_registration(
            &consumers.settings,
            &request(
                seq(&[super_chord(2)]),
                "settings",
                ShortcutAction::Consumer,
                100,
            ),
            5,
        )
        .unwrap_err();
    assert_eq!(stale_route, ControlError::StaleReservedSet);
    let view_on_route = publish_view(&mut desktop, 6, vec![]);
    assert_eq!(view_on_route.route_generation, 7);
    assert_eq!(desktop.read_reserved_control_view(), Some(view_on_route));
    assert!(desktop
        .submit_shortcut_registration(
            &consumers.settings,
            &request(
                seq(&[super_chord(2)]),
                "settings",
                ShortcutAction::Consumer,
                100,
            ),
            5,
        )
        .is_ok());

    assert_eq!(
        desktop.set_keymap_generation(3, Authority::Application),
        Err(DomainError::NotAuthorized)
    );
}

#[test]
fn keymap_change_seals_old_registrations_and_cancels_pending_prefix() {
    let (mut desktop, window, consumers) = setup();
    open_view(&mut desktop, 4, vec![]);
    let combo = seq(&[plain(1), plain(2)]);
    let receipt = desktop
        .submit_shortcut_registration(
            &consumers.shell,
            &request(combo.clone(), "combo", ShortcutAction::Consumer, 100),
            10,
        )
        .unwrap();
    assert_eq!(receipt.registration_generation, 1);

    let pending = desktop.keyboard_press(plain(1), 11);
    assert!(pending.consumed);
    assert!(pending.deliveries.is_empty());

    desktop
        .set_keymap_generation(2, Authority::TrustedHost)
        .unwrap();
    open_view(&mut desktop, 5, vec![]);
    assert!(desktop.keyboard_release(KeySymbol(1)).deliveries.is_empty());

    let second = desktop.keyboard_press(plain(2), 20);
    assert!(second.activation.is_none());
    assert_eq!(second.deliveries.len(), 1);
    assert_eq!(second.deliveries[0].target, window);

    let first_again = desktop.keyboard_press(plain(1), 21);
    assert!(first_again.activation.is_none());
    assert_eq!(first_again.deliveries.len(), 1);
    let second_again = desktop.keyboard_press(plain(2), 22);
    assert!(second_again.activation.is_none());
    assert_eq!(second_again.deliveries.len(), 1);

    let renewed = desktop
        .submit_shortcut_registration(
            &consumers.shell,
            &request(combo.clone(), "combo", ShortcutAction::Consumer, 200),
            23,
        )
        .unwrap();
    assert_eq!(renewed.registration_generation, 2);
    desktop.keyboard_press(plain(1), 24);
    let fired = desktop.keyboard_press(plain(2), 25);
    assert_eq!(
        fired.activation.unwrap().registration_id,
        renewed.registration_id
    );
}

#[test]
fn route_change_seals_registrations_and_late_input() {
    let (mut desktop, window, consumers) = setup();
    open_view(&mut desktop, 4, vec![]);
    let combo = seq(&[plain(1), plain(2)]);
    let receipt = desktop
        .submit_shortcut_registration(
            &consumers.shell,
            &request(combo.clone(), "combo", ShortcutAction::Consumer, 100),
            10,
        )
        .unwrap();
    let pending = desktop.keyboard_press(plain(1), 11);
    assert!(pending.consumed);

    desktop
        .set_seat_input_route_generation(2, Authority::TrustedHost)
        .unwrap();
    open_view(&mut desktop, 5, vec![]);
    assert!(desktop.keyboard_release(KeySymbol(1)).deliveries.is_empty());
    let late = desktop.keyboard_press(plain(2), 12);
    assert!(!late.consumed);
    assert!(late.activation.is_none());
    assert_eq!(late.deliveries.len(), 1);
    assert_eq!(late.deliveries[0].target, window);

    let renewed = desktop
        .submit_shortcut_registration(
            &consumers.shell,
            &request(combo.clone(), "combo", ShortcutAction::Consumer, 200),
            13,
        )
        .unwrap();
    assert_ne!(renewed.registration_id, receipt.registration_id);
    assert_eq!(renewed.route_generation, 2);
    desktop.keyboard_press(plain(1), 14);
    let fired = desktop.keyboard_press(plain(2), 15);
    assert_eq!(
        fired.activation.unwrap().registration_id,
        renewed.registration_id
    );
}

#[test]
fn seat_change_discards_old_registrations_and_old_seat_context() {
    let (mut desktop, window, consumers) = setup();
    open_view(&mut desktop, 4, vec![]);
    let shortcut = seq(&[super_chord(1)]);
    desktop
        .submit_shortcut_registration(
            &consumers.shell,
            &request(shortcut.clone(), "launcher", ShortcutAction::Consumer, 100),
            10,
        )
        .unwrap();

    desktop.configure_consumer_login(1, 2, 2);
    let old_seat = desktop
        .submit_shortcut_registration(
            &consumers.shell,
            &request(shortcut.clone(), "launcher", ShortcutAction::Consumer, 100),
            11,
        )
        .unwrap_err();
    assert_eq!(old_seat, ControlError::NotAuthorized);

    open_view(&mut desktop, 5, vec![]);
    let old_trigger = desktop.keyboard_press(super_chord(1), 12);
    assert!(old_trigger.activation.is_none());
    assert_eq!(old_trigger.deliveries.len(), 1);
    assert_eq!(old_trigger.deliveries[0].target, window);

    let subject = desktop.register_subject();
    let scope = desktop
        .grant_scope(subject, ScopeRange::new().with_window(window))
        .unwrap();
    let shell = context(&desktop, ConsumerRole::Shell, 3, subject, scope);
    desktop.bind_consumer(&shell).unwrap();
    let receipt = desktop
        .submit_shortcut_registration(
            &shell,
            &request(shortcut, "launcher", ShortcutAction::Consumer, 100),
            13,
        )
        .unwrap();
    assert_eq!(receipt.seat, 2);
    let fired = desktop.keyboard_press(super_chord(1), 14);
    assert_eq!(
        fired.activation.unwrap().registration_id,
        receipt.registration_id
    );
}

#[test]
fn same_key_and_prefix_conflicts_keep_the_earlier_binding() {
    let (mut desktop, _window, consumers) = setup();
    open_view(&mut desktop, 4, vec![]);
    let launcher = seq(&[super_chord(1)]);
    desktop
        .submit_shortcut_registration(
            &consumers.shell,
            &request(launcher.clone(), "launcher", ShortcutAction::Consumer, 100),
            10,
        )
        .unwrap();

    let same = desktop
        .submit_shortcut_registration(
            &consumers.settings,
            &request(launcher.clone(), "stolen", ShortcutAction::Consumer, 100),
            11,
        )
        .unwrap_err();
    assert_eq!(same, ControlError::ShortcutConflict);
    assert_eq!(same.to_string(), "shortcut_conflict");

    let extended = desktop
        .submit_shortcut_registration(
            &consumers.settings,
            &request(
                seq(&[super_chord(1), plain(2)]),
                "extended",
                ShortcutAction::Consumer,
                100,
            ),
            11,
        )
        .unwrap_err();
    assert_eq!(extended, ControlError::ShortcutConflict);

    let re_register = desktop
        .submit_shortcut_registration(
            &consumers.shell,
            &request(
                launcher.clone(),
                "replacement",
                ShortcutAction::Consumer,
                100,
            ),
            11,
        )
        .unwrap_err();
    assert_eq!(re_register, ControlError::ShortcutConflict);

    let owned_prefix = seq(&[super_chord(3), plain(4)]);
    desktop
        .submit_shortcut_registration(
            &consumers.shell,
            &request(owned_prefix, "combo", ShortcutAction::Consumer, 100),
            12,
        )
        .unwrap();
    let shorter_conflict = desktop
        .submit_shortcut_registration(
            &consumers.settings,
            &request(
                seq(&[super_chord(3)]),
                "shorter",
                ShortcutAction::Consumer,
                100,
            ),
            12,
        )
        .unwrap_err();
    assert_eq!(shorter_conflict, ControlError::ShortcutConflict);

    let settings_receipt = desktop
        .submit_shortcut_registration(
            &consumers.settings,
            &request(
                seq(&[super_chord(5)]),
                "settings",
                ShortcutAction::Consumer,
                100,
            ),
            13,
        )
        .unwrap();
    assert_eq!(
        desktop
            .keyboard_press(super_chord(1), 14)
            .activation
            .unwrap()
            .owner,
        ShortcutOwner {
            role: ConsumerRole::Shell,
            subject: consumers.shell.subject,
        }
    );
    assert_eq!(
        desktop
            .keyboard_press(super_chord(5), 15)
            .activation
            .unwrap()
            .owner,
        ShortcutOwner {
            role: ConsumerRole::Settings,
            subject: consumers.settings.subject,
        }
    );
    assert_eq!(settings_receipt.owner.role, ConsumerRole::Settings);
}

#[test]
fn revoked_scope_cancels_pending_and_revoked_sequence_has_no_effect() {
    let (mut desktop, window, consumers) = setup();
    open_view(&mut desktop, 4, vec![seq(&[super_chord(9)])]);
    desktop
        .submit_shortcut_registration(
            &consumers.shell,
            &request(
                seq(&[plain(1), plain(2)]),
                "combo",
                ShortcutAction::Consumer,
                100,
            ),
            10,
        )
        .unwrap();
    desktop
        .submit_shortcut_registration(
            &consumers.shell,
            &request(seq(&[plain(4)]), "single", ShortcutAction::Consumer, 100),
            10,
        )
        .unwrap();

    let pending = desktop.keyboard_press(plain(1), 11);
    assert!(pending.consumed);
    assert!(pending.deliveries.is_empty());
    desktop.revoke_scope(consumers.shell.scope).unwrap();
    assert!(desktop.keyboard_release(KeySymbol(1)).deliveries.is_empty());

    let revoked_prefix_start = desktop.keyboard_press(plain(1), 12);
    assert!(!revoked_prefix_start.consumed);
    assert_eq!(
        revoked_prefix_start.deliveries,
        vec![KeyDelivery {
            target: window,
            chord: plain(1),
            pressed: true,
        }]
    );
    assert_eq!(
        desktop.keyboard_release(KeySymbol(1)).deliveries,
        vec![KeyDelivery {
            target: window,
            chord: plain(1),
            pressed: false,
        }]
    );

    let after_revoke = desktop.keyboard_press(plain(2), 12);
    assert!(after_revoke.activation.is_none());
    assert!(!after_revoke.consumed);
    assert_eq!(
        after_revoke.deliveries,
        vec![KeyDelivery {
            target: window,
            chord: plain(2),
            pressed: true,
        }]
    );

    let revoked_shortcut = desktop.keyboard_press(plain(4), 13);
    assert!(!revoked_shortcut.consumed);
    assert_eq!(
        revoked_shortcut.deliveries,
        vec![KeyDelivery {
            target: window,
            chord: plain(4),
            pressed: true,
        }]
    );
    assert!(revoked_shortcut.activation.is_none());
    assert_eq!(
        desktop.keyboard_release(KeySymbol(4)).deliveries,
        vec![KeyDelivery {
            target: window,
            chord: plain(4),
            pressed: false,
        }]
    );

    let reserved = desktop.keyboard_press(super_chord(9), 13);
    assert!(reserved.consumed);
    assert!(reserved.deliveries.is_empty());
    assert!(reserved.activation.is_none());

    let receipt = desktop
        .submit_shortcut_registration(
            &consumers.settings,
            &request(
                seq(&[plain(4)]),
                "settings action",
                ShortcutAction::Consumer,
                200,
            ),
            14,
        )
        .unwrap();
    let fired = desktop.keyboard_press(plain(4), 15);
    assert_eq!(
        fired.activation.unwrap().registration_id,
        receipt.registration_id
    );
}

#[test]
fn trigger_rechecks_shell_intent_target_scope() {
    let (mut desktop, window, consumers) = setup();
    let other = desktop.create_workspace();
    let scope = desktop
        .grant_scope(
            consumers.shell.subject,
            ScopeRange::new().with_window(window).with_workspace(other),
        )
        .unwrap();
    let mut shell = consumers.shell;
    shell.scope = scope;
    desktop.bind_consumer(&shell).unwrap();
    open_view(&mut desktop, 4, vec![]);
    let action = ShortcutAction::ShellIntent {
        intent: ShellIntent::SwitchWorkspace { workspace: other },
    };
    let receipt = desktop
        .submit_shortcut_registration(
            &shell,
            &request(seq(&[super_chord(1)]), "workspace", action.clone(), 100),
            10,
        )
        .unwrap();
    let fired = desktop.keyboard_press(super_chord(1), 11);
    let activation = fired.activation.expect("in-scope workspace action fires");
    assert_eq!(activation.registration_id, receipt.registration_id);
    assert_eq!(activation.action, action);

    desktop
        .update_scope(scope, ScopeRange::new().with_window(window))
        .unwrap();
    let narrowed = desktop.keyboard_press(super_chord(1), 12);
    assert!(!narrowed.consumed);
    assert_eq!(
        narrowed.deliveries,
        vec![KeyDelivery {
            target: window,
            chord: super_chord(1),
            pressed: true,
        }]
    );
    assert!(narrowed.activation.is_none());
}

#[test]
fn trigger_rechecks_shell_intent_target_legality() {
    let (mut desktop, window, consumers) = setup();
    open_view(&mut desktop, 4, vec![]);
    let action = ShortcutAction::ShellIntent {
        intent: ShellIntent::ActivateWindow { window },
    };
    desktop
        .submit_shortcut_registration(
            &consumers.shell,
            &request(seq(&[super_chord(1)]), "activate", action, 100),
            10,
        )
        .unwrap();
    assert!(desktop
        .keyboard_press(super_chord(1), 11)
        .activation
        .is_some());

    let other = desktop.create_workspace();
    desktop
        .set_active_workspace(other, Authority::TrustedHost)
        .unwrap();
    let hidden = desktop.keyboard_press(super_chord(1), 12);
    assert!(!hidden.consumed);
    assert!(hidden.deliveries.is_empty());
    assert!(hidden.activation.is_none());
}

#[test]
fn activation_requires_current_read_control_view() {
    let (mut desktop, _window, consumers) = setup();
    open_view(&mut desktop, 5, vec![]);
    desktop
        .submit_shortcut_registration(
            &consumers.shell,
            &request(
                seq(&[super_chord(1)]),
                "launcher",
                ShortcutAction::Consumer,
                100,
            ),
            10,
        )
        .unwrap();
    let first = desktop.keyboard_press(super_chord(1), 11);
    assert_eq!(first.activation.unwrap().reserved_set_generation, 5);

    publish_view(&mut desktop, 6, vec![]);
    let stale = desktop.keyboard_press(super_chord(1), 12);
    assert!(!stale.consumed);
    assert_eq!(
        stale.deliveries,
        vec![KeyDelivery {
            target: _window,
            chord: super_chord(1),
            pressed: true,
        }]
    );
    assert!(stale.activation.is_none());

    assert_eq!(
        desktop
            .read_reserved_control_view()
            .unwrap()
            .reserved_set_generation,
        6
    );
    let reread = desktop.keyboard_press(super_chord(1), 13);
    assert_eq!(reread.activation.unwrap().reserved_set_generation, 6);

    publish_view(&mut desktop, 7, vec![seq(&[super_chord(1)])]);
    assert_eq!(
        desktop
            .read_reserved_control_view()
            .unwrap()
            .reserved_set_generation,
        7
    );
    let reserved = desktop.keyboard_press(super_chord(1), 14);
    assert!(reserved.consumed);
    assert!(reserved.deliveries.is_empty());
    assert!(reserved.activation.is_none());
}

#[test]
fn unread_reserved_view_does_not_capture_ordinary_prefix_and_rereads_apply_reserved_set() {
    let (mut desktop, window, consumers) = setup();
    open_view(&mut desktop, 4, vec![]);
    let combo = seq(&[plain(1), plain(2)]);
    desktop
        .submit_shortcut_registration(
            &consumers.shell,
            &request(combo.clone(), "combo", ShortcutAction::Consumer, 100),
            10,
        )
        .unwrap();

    let newer = publish_view(&mut desktop, 5, vec![seq(&[super_chord(8)])]);
    let first = desktop.keyboard_press(plain(1), 11);
    assert!(!first.consumed);
    assert!(first.activation.is_none());
    assert_eq!(
        first.deliveries,
        vec![KeyDelivery {
            target: window,
            chord: plain(1),
            pressed: true,
        }]
    );
    assert_eq!(
        desktop.keyboard_release(KeySymbol(1)).deliveries,
        vec![KeyDelivery {
            target: window,
            chord: plain(1),
            pressed: false,
        }]
    );

    let protected = desktop.keyboard_press(super_chord(8), 12);
    assert!(protected.consumed);
    assert!(protected.deliveries.is_empty());
    assert!(protected.activation.is_none());
    assert!(desktop.keyboard_release(KeySymbol(8)).deliveries.is_empty());

    assert_eq!(desktop.read_reserved_control_view(), Some(newer));
    let first_after_read = desktop.keyboard_press(plain(1), 13);
    assert!(first_after_read.consumed);
    assert!(first_after_read.deliveries.is_empty());
    assert!(first_after_read.activation.is_none());
    let fired = desktop.keyboard_press(plain(2), 14);
    let activation = fired.activation.expect("registered combo still fires");
    assert_eq!(activation.sequence, combo);
    assert_eq!(activation.reserved_set_generation, 5);

    publish_view(&mut desktop, 6, vec![combo.clone()]);
    assert_eq!(
        desktop
            .read_reserved_control_view()
            .unwrap()
            .reserved_set_generation,
        6
    );
    let reserved_first = desktop.keyboard_press(plain(1), 15);
    assert!(reserved_first.consumed);
    assert!(reserved_first.deliveries.is_empty());
    assert!(reserved_first.activation.is_none());
    let reserved_second = desktop.keyboard_press(plain(2), 16);
    assert!(reserved_second.consumed);
    assert!(reserved_second.deliveries.is_empty());
    assert!(reserved_second.activation.is_none());
}

#[test]
fn expired_registration_stops_triggering_and_releases_its_key() {
    let (mut desktop, window, consumers) = setup();
    open_view(&mut desktop, 4, vec![]);
    let shortcut = seq(&[super_chord(1)]);
    let expired = desktop
        .submit_shortcut_registration(
            &consumers.shell,
            &request(shortcut.clone(), "expired", ShortcutAction::Consumer, 50),
            50,
        )
        .unwrap_err();
    assert_eq!(expired, ControlError::ShortcutExpired);

    desktop
        .submit_shortcut_registration(
            &consumers.shell,
            &request(shortcut.clone(), "launcher", ShortcutAction::Consumer, 100),
            10,
        )
        .unwrap();
    assert!(desktop
        .keyboard_press(super_chord(1), 99)
        .activation
        .is_some());
    let expired_trigger = desktop.keyboard_press(super_chord(1), 100);
    assert!(expired_trigger.activation.is_none());
    assert_eq!(expired_trigger.deliveries.len(), 1);
    assert_eq!(expired_trigger.deliveries[0].target, window);

    let receipt = desktop
        .submit_shortcut_registration(
            &consumers.settings,
            &request(shortcut, "settings", ShortcutAction::Consumer, 200),
            100,
        )
        .unwrap();
    assert_eq!(
        desktop
            .keyboard_press(super_chord(1), 101)
            .activation
            .unwrap()
            .registration_id,
        receipt.registration_id
    );
}

#[test]
fn unmatched_keys_route_to_current_legal_focus_and_mismatch_flushes_prefix() {
    let (mut desktop, window, consumers) = setup();
    open_view(&mut desktop, 4, vec![]);
    desktop
        .submit_shortcut_registration(
            &consumers.shell,
            &request(
                seq(&[plain(1), plain(2)]),
                "combo",
                ShortcutAction::Consumer,
                100,
            ),
            10,
        )
        .unwrap();

    let direct = desktop.keyboard_press(plain(7), 11);
    assert!(!direct.consumed);
    assert_eq!(
        direct.deliveries,
        vec![KeyDelivery {
            target: window,
            chord: plain(7),
            pressed: true,
        }]
    );

    let pending = desktop.keyboard_press(plain(1), 12);
    assert!(pending.consumed);
    assert!(pending.deliveries.is_empty());
    let mismatch = desktop.keyboard_press(plain(8), 13);
    assert!(!mismatch.consumed);
    assert!(mismatch.activation.is_none());
    assert_eq!(
        mismatch.deliveries,
        vec![
            KeyDelivery {
                target: window,
                chord: plain(1),
                pressed: true,
            },
            KeyDelivery {
                target: window,
                chord: plain(8),
                pressed: true,
            },
        ]
    );

    let other = desktop.create_workspace();
    desktop
        .set_active_workspace(other, Authority::TrustedHost)
        .unwrap();
    let no_focus = desktop.keyboard_press(plain(9), 14);
    assert!(no_focus.deliveries.is_empty());
    assert!(!no_focus.consumed);
    assert!(no_focus.activation.is_none());
}

#[test]
fn matched_sequence_is_consumed_without_leaking_to_focus() {
    let (mut desktop, window, consumers) = setup();
    open_view(&mut desktop, 4, vec![]);
    desktop
        .submit_shortcut_registration(
            &consumers.shell,
            &request(
                seq(&[super_chord(1), super_chord(2)]),
                "combo",
                ShortcutAction::Consumer,
                100,
            ),
            10,
        )
        .unwrap();

    let before = desktop.keyboard_press(plain(7), 11);
    assert_eq!(before.deliveries.len(), 1);
    let first = desktop.keyboard_press(super_chord(1), 12);
    assert!(first.consumed);
    assert!(first.deliveries.is_empty());
    let second = desktop.keyboard_press(super_chord(2), 13);
    assert!(second.consumed);
    assert!(second.deliveries.is_empty());
    assert!(second.activation.is_some());
    assert!(desktop.keyboard_release(KeySymbol(1)).deliveries.is_empty());
    assert!(desktop.keyboard_release(KeySymbol(2)).deliveries.is_empty());

    let after = desktop.keyboard_press(plain(8), 14);
    assert_eq!(after.deliveries.len(), 1);
    assert_eq!(after.deliveries[0].target, window);
    let release = desktop.keyboard_release(KeySymbol(8));
    assert_eq!(
        release.deliveries,
        vec![KeyDelivery {
            target: window,
            chord: plain(8),
            pressed: false,
        }]
    );
}

#[test]
fn old_key_release_is_not_delivered_to_new_focus() {
    let (mut desktop, first, consumers) = setup();
    let second = wayland_window(&mut desktop, Rect::new(250, 0, 200, 200));
    desktop
        .set_keyboard_focus(Some(first), Authority::TrustedHost)
        .unwrap();
    open_view(&mut desktop, 4, vec![]);
    desktop
        .submit_shortcut_registration(
            &consumers.shell,
            &request(
                seq(&[super_chord(1)]),
                "launcher",
                ShortcutAction::Consumer,
                100,
            ),
            10,
        )
        .unwrap();

    let press = desktop.keyboard_press(plain(5), 11);
    assert_eq!(press.deliveries[0].target, first);
    desktop
        .set_keyboard_focus(Some(second), Authority::TrustedHost)
        .unwrap();
    assert!(desktop.keyboard_release(KeySymbol(5)).deliveries.is_empty());

    let second_press = desktop.keyboard_press(plain(6), 12);
    assert_eq!(second_press.deliveries[0].target, second);
    let second_release = desktop.keyboard_release(KeySymbol(6));
    assert_eq!(
        second_release.deliveries,
        vec![KeyDelivery {
            target: second,
            chord: plain(6),
            pressed: false,
        }]
    );

    let consumed_press = desktop.keyboard_press(super_chord(1), 13);
    assert!(consumed_press.consumed);
    desktop
        .set_keyboard_focus(Some(first), Authority::TrustedHost)
        .unwrap();
    assert!(desktop.keyboard_release(KeySymbol(1)).deliveries.is_empty());
}

#[test]
fn settings_register_consumer_actions_but_not_shell_intents() {
    let (mut desktop, window, consumers) = setup();
    open_view(&mut desktop, 4, vec![]);
    let settings_receipt = desktop
        .submit_shortcut_registration(
            &consumers.settings,
            &request(
                seq(&[plain(1)]),
                "settings action",
                ShortcutAction::Consumer,
                100,
            ),
            10,
        )
        .unwrap();
    assert_eq!(settings_receipt.owner.role, ConsumerRole::Settings);

    let shell_target = desktop
        .submit_shortcut_registration(
            &consumers.settings,
            &request(
                seq(&[plain(2)]),
                "activate",
                ShortcutAction::ShellIntent {
                    intent: ShellIntent::ActivateWindow { window },
                },
                100,
            ),
            10,
        )
        .unwrap_err();
    assert_eq!(shell_target, ControlError::NotAuthorized);

    let shell_receipt = desktop
        .submit_shortcut_registration(
            &consumers.shell,
            &request(
                seq(&[plain(2)]),
                "activate",
                ShortcutAction::ShellIntent {
                    intent: ShellIntent::ActivateWindow { window },
                },
                100,
            ),
            10,
        )
        .unwrap();
    assert_eq!(shell_receipt.owner.role, ConsumerRole::Shell);
    let fired = desktop.keyboard_press(plain(2), 11);
    assert_eq!(
        fired.activation.unwrap().registration_id,
        shell_receipt.registration_id
    );
}

#[test]
fn invalid_registration_definitions_are_rejected_without_side_effects() {
    let (mut desktop, _window, consumers) = setup();
    open_view(&mut desktop, 4, vec![]);
    let empty_sequence = desktop
        .submit_shortcut_registration(
            &consumers.shell,
            &request(
                KeySequence { chords: Vec::new() },
                "launcher",
                ShortcutAction::Consumer,
                100,
            ),
            10,
        )
        .unwrap_err();
    assert_eq!(empty_sequence, ControlError::InvalidShortcut);
    let empty_purpose = desktop
        .submit_shortcut_registration(
            &consumers.shell,
            &request(seq(&[plain(1)]), "  ", ShortcutAction::Consumer, 100),
            10,
        )
        .unwrap_err();
    assert_eq!(empty_purpose, ControlError::InvalidShortcut);
    let long_purpose = desktop
        .submit_shortcut_registration(
            &consumers.shell,
            &request(
                seq(&[plain(1)]),
                &"x".repeat(MAX_SHORTCUT_PURPOSE_LEN + 1),
                ShortcutAction::Consumer,
                100,
            ),
            10,
        )
        .unwrap_err();
    assert_eq!(long_purpose, ControlError::InvalidShortcut);
    let press = desktop.keyboard_press(plain(1), 11);
    assert!(press.deliveries.len() == 1);
    assert!(press.activation.is_none());
}

#[test]
fn older_reserved_set_snapshot_is_rejected_without_displacing_current_view() {
    let (mut desktop, _window, consumers) = setup();
    let current = open_view(&mut desktop, 9, vec![seq(&[super_chord(2)])]);
    let stale = ReservedSetControlView {
        reserved_set_generation: 8,
        reserved_combinations: vec![],
        ..current
    };
    assert_eq!(
        desktop.publish_reserved_control_view(stale, Authority::TrustedHost),
        Err(DomainError::StaleControlView)
    );

    let reserved = desktop
        .submit_shortcut_registration(
            &consumers.settings,
            &request(
                seq(&[super_chord(2)]),
                "reserved",
                ShortcutAction::Consumer,
                100,
            ),
            10,
        )
        .unwrap_err();
    assert_eq!(reserved, ControlError::SystemReservedCombination);

    let press = desktop.keyboard_press(super_chord(2), 11);
    assert!(press.consumed);
    assert!(press.deliveries.is_empty());
    assert!(press.activation.is_none());

    assert!(desktop
        .submit_shortcut_registration(
            &consumers.shell,
            &request(
                seq(&[super_chord(3)]),
                "other",
                ShortcutAction::Consumer,
                100,
            ),
            10,
        )
        .is_ok());
}

#[test]
fn released_prefix_key_is_replayed_in_press_release_order_on_mismatch() {
    let (mut desktop, window, consumers) = setup();
    open_view(&mut desktop, 4, vec![]);
    desktop
        .submit_shortcut_registration(
            &consumers.shell,
            &request(
                seq(&[plain(1), plain(2)]),
                "combo",
                ShortcutAction::Consumer,
                100,
            ),
            10,
        )
        .unwrap();

    let pending = desktop.keyboard_press(plain(1), 11);
    assert!(pending.consumed);
    assert!(pending.deliveries.is_empty());
    let release = desktop.keyboard_release(KeySymbol(1));
    assert!(release.consumed);
    assert!(release.deliveries.is_empty());

    let mismatch = desktop.keyboard_press(plain(8), 12);
    assert!(!mismatch.consumed);
    assert!(mismatch.activation.is_none());
    assert_eq!(
        mismatch.deliveries,
        vec![
            KeyDelivery {
                target: window,
                chord: plain(1),
                pressed: true,
            },
            KeyDelivery {
                target: window,
                chord: plain(1),
                pressed: false,
            },
            KeyDelivery {
                target: window,
                chord: plain(8),
                pressed: true,
            },
        ]
    );
    assert_eq!(
        desktop.keyboard_release(KeySymbol(8)).deliveries,
        vec![KeyDelivery {
            target: window,
            chord: plain(8),
            pressed: false,
        }]
    );
}

#[test]
fn focus_change_does_not_replay_pending_prefix_to_new_focus() {
    let (mut desktop, first, consumers) = setup();
    let second = wayland_window(&mut desktop, Rect::new(250, 0, 200, 200));
    desktop
        .set_keyboard_focus(Some(first), Authority::TrustedHost)
        .unwrap();
    open_view(&mut desktop, 4, vec![]);
    desktop
        .submit_shortcut_registration(
            &consumers.shell,
            &request(
                seq(&[plain(1), plain(2)]),
                "combo",
                ShortcutAction::Consumer,
                100,
            ),
            10,
        )
        .unwrap();

    assert!(desktop.keyboard_press(plain(1), 11).consumed);
    assert!(desktop.keyboard_release(KeySymbol(1)).deliveries.is_empty());
    let same_focus = desktop.keyboard_press(plain(8), 12);
    assert!(!same_focus.consumed);
    assert_eq!(
        same_focus.deliveries,
        vec![
            KeyDelivery {
                target: first,
                chord: plain(1),
                pressed: true,
            },
            KeyDelivery {
                target: first,
                chord: plain(1),
                pressed: false,
            },
            KeyDelivery {
                target: first,
                chord: plain(8),
                pressed: true,
            },
        ]
    );
    assert_eq!(
        desktop.keyboard_release(KeySymbol(8)).deliveries,
        vec![KeyDelivery {
            target: first,
            chord: plain(8),
            pressed: false,
        }]
    );

    let second_pending = desktop.keyboard_press(plain(1), 13);
    assert!(second_pending.consumed);
    assert!(second_pending.deliveries.is_empty());
    assert!(desktop.keyboard_release(KeySymbol(1)).deliveries.is_empty());
    desktop
        .set_keyboard_focus(Some(second), Authority::TrustedHost)
        .unwrap();

    let mismatch = desktop.keyboard_press(plain(8), 14);
    assert!(!mismatch.consumed);
    assert!(mismatch.activation.is_none());
    assert_eq!(
        mismatch.deliveries,
        vec![KeyDelivery {
            target: second,
            chord: plain(8),
            pressed: true,
        }]
    );
}

#[test]
fn moving_workspace_requires_whole_window_tree_scope_at_trigger() {
    let mut desktop = desktop();
    let root = map_wayland_node(&mut desktop, Rect::new(0, 0, 200, 200));
    desktop
        .set_keyboard_focus(Some(root.window), Authority::TrustedHost)
        .unwrap();
    let target_workspace = desktop.create_workspace();
    let subject = desktop.register_subject();
    let scope = desktop
        .grant_scope(
            subject,
            ScopeRange::new()
                .with_window(root.window)
                .with_workspace(target_workspace),
        )
        .unwrap();
    let shell = context(&desktop, ConsumerRole::Shell, 1, subject, scope);
    desktop.bind_consumer(&shell).unwrap();
    open_view(&mut desktop, 4, vec![]);
    let action = ShortcutAction::ShellIntent {
        intent: ShellIntent::SetLayout {
            window: root.window,
            layout: LayoutIntent::MoveToWorkspace(target_workspace),
        },
    };
    let receipt = desktop
        .submit_shortcut_registration(
            &shell,
            &request(seq(&[super_chord(1)]), "move", action, 100),
            10,
        )
        .unwrap();
    let first = desktop.keyboard_press(super_chord(1), 11);
    assert_eq!(
        first.activation.unwrap().registration_id,
        receipt.registration_id
    );

    let _popup = map_wayland_popup(&mut desktop, &root, Rect::new(10, 10, 50, 50));
    let blocked = desktop.keyboard_press(super_chord(1), 12);
    assert!(!blocked.consumed);
    assert!(blocked.activation.is_none());
    assert_eq!(
        blocked.deliveries,
        vec![KeyDelivery {
            target: root.window,
            chord: super_chord(1),
            pressed: true,
        }]
    );
}

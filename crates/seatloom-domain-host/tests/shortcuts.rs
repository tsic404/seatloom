use seatloom_domain_host::domain::{
    ConsumerContext, ConsumerRole, ControlError, DomainError, IntentId, IntentStatus, KeyChord,
    KeyDelivery, KeyModifiers, KeySequence, KeySymbol, ReservedSetControlView, ScopeRange,
    ShellIntent, ShellRequest, ShortcutAction, ShortcutApproval, ShortcutOwner,
    ShortcutRegistrationRequest,
};
use seatloom_domain_host::generation::{EndpointRef, HostGeneration, LaunchId};
use seatloom_domain_host::geometry::Rect;
use seatloom_domain_host::host::{HostScope, ProcessIdentity};
use seatloom_domain_host::runtime::DomainHostRuntime;
use seatloom_domain_host::wire::WaylandWindowObservation;

fn generation() -> HostGeneration {
    HostGeneration::from_bytes([5u8; 16]).unwrap()
}

fn host_scope() -> HostScope {
    HostScope {
        login_instance: 1,
        login_generation: 1,
        domain: 11,
        seat: 1,
        uid: 1000,
    }
}

fn observation(window: u64) -> WaylandWindowObservation {
    WaylandWindowObservation {
        launch_id: LaunchId::from_bytes([1u8; 16]).unwrap(),
        endpoint: EndpointRef::from_bytes([2u8; 16]).unwrap(),
        owner: ProcessIdentity {
            pid: 100,
            start_time: 1,
            uid: 1000,
            supervised_instance: 1,
        },
        window,
        view: 1,
        revision: 1,
        width: 80,
        height: 60,
        content_revision: 1,
        content_digest: 7,
    }
}

fn context(
    role: ConsumerRole,
    connection: u64,
    subject: seatloom_domain_host::domain::SubjectId,
    scope: seatloom_domain_host::domain::ScopeId,
) -> ConsumerContext {
    ConsumerContext {
        role,
        login_instance: 1,
        login_generation: 1,
        domain: 11,
        host_generation: generation(),
        seat: 1,
        connection,
        subject,
        scope,
    }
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

#[test]
fn runtime_entry_arbitrates_shortcuts_against_current_seat_view() {
    let mut runtime =
        DomainHostRuntime::new(11, generation(), &host_scope(), Rect::new(0, 0, 1024, 768))
            .unwrap();
    let window = runtime.apply_wayland_observation(&observation(7)).unwrap();
    let shell_subject = runtime.desktop_mut().register_subject();
    let shell_scope = runtime
        .desktop_mut()
        .grant_scope(shell_subject, ScopeRange::new().with_window(window))
        .unwrap();
    let shell = context(ConsumerRole::Shell, 41, shell_subject, shell_scope);
    runtime.bind_consumer(&shell).unwrap();
    let settings_subject = runtime.desktop_mut().register_subject();
    let settings_scope = runtime
        .desktop_mut()
        .grant_scope(settings_subject, ScopeRange::new().with_window(window))
        .unwrap();
    let settings = context(ConsumerRole::Settings, 42, settings_subject, settings_scope);
    runtime.bind_consumer(&settings).unwrap();
    let activation = runtime
        .submit_shell_intent(
            &shell,
            &ShellRequest {
                id: IntentId(1),
                expected_scene_revision: runtime.desktop().scene_revision(),
                intent: ShellIntent::ActivateWindow { window },
            },
        )
        .unwrap();
    assert_eq!(activation.status, IntentStatus::Applied);
    assert_eq!(runtime.desktop().keyboard_target(), Some(window));

    runtime.set_keymap_generation(3).unwrap();
    runtime.set_seat_input_route_generation(7).unwrap();
    let reserved = KeySequence::single(super_chord(2));
    let view = ReservedSetControlView {
        seat: 1,
        reserved_set_generation: 11,
        route_generation: 7,
        keymap_generation: 3,
        reserved_combinations: vec![reserved.clone()],
    };
    runtime.publish_reserved_control_view(view.clone()).unwrap();
    assert_eq!(
        runtime.publish_reserved_control_view(ReservedSetControlView {
            seat: 2,
            reserved_set_generation: 12,
            ..view.clone()
        }),
        Err(DomainError::InvalidControlView)
    );

    let shortcut = KeySequence::single(super_chord(1));
    let stale = runtime
        .submit_shortcut_registration(
            &shell,
            &request(shortcut.clone(), "launcher", ShortcutAction::Consumer, 100),
            10,
        )
        .unwrap_err();
    assert_eq!(stale, ControlError::StaleReservedSet);
    assert_eq!(runtime.read_reserved_control_view(), Some(view.clone()));

    let receipt = runtime
        .submit_shortcut_registration(
            &shell,
            &request(shortcut.clone(), "launcher", ShortcutAction::Consumer, 100),
            10,
        )
        .unwrap();
    assert_eq!(
        receipt.owner,
        ShortcutOwner {
            role: ConsumerRole::Shell,
            subject: shell_subject,
        }
    );
    assert_eq!(receipt.approval, ShortcutApproval::Approved);
    assert_eq!(receipt.reserved_set_generation, 11);
    let denied = runtime
        .submit_shortcut_registration(
            &settings,
            &request(reserved, "reserved", ShortcutAction::Consumer, 100),
            10,
        )
        .unwrap_err();
    assert_eq!(denied, ControlError::SystemReservedCombination);

    let fired = runtime.keyboard_press(super_chord(1), 20);
    assert!(fired.consumed);
    assert!(fired.deliveries.is_empty());
    let activation = fired.activation.expect("approved shortcut fires");
    assert_eq!(activation.registration_id, receipt.registration_id);
    assert_eq!(activation.owner, receipt.owner);

    let reserved_press = runtime.keyboard_press(super_chord(2), 21);
    assert!(reserved_press.consumed);
    assert!(reserved_press.deliveries.is_empty());
    assert!(reserved_press.activation.is_none());

    let ordinary = runtime.keyboard_press(plain(5), 22);
    assert!(!ordinary.consumed);
    assert_eq!(
        ordinary.deliveries,
        vec![KeyDelivery {
            target: window,
            chord: plain(5),
            pressed: true,
        }]
    );
    assert_eq!(
        runtime.keyboard_release(KeySymbol(5)).deliveries,
        vec![KeyDelivery {
            target: window,
            chord: plain(5),
            pressed: false,
        }]
    );

    runtime.set_seat_input_route_generation(8).unwrap();
    let late = runtime.keyboard_press(super_chord(1), 23);
    assert!(!late.consumed);
    assert!(late.activation.is_none());
    assert_eq!(
        late.deliveries,
        vec![KeyDelivery {
            target: window,
            chord: super_chord(1),
            pressed: true,
        }]
    );

    let renewed_view = ReservedSetControlView {
        reserved_set_generation: 12,
        route_generation: 8,
        ..view
    };
    runtime
        .publish_reserved_control_view(renewed_view.clone())
        .unwrap();
    assert_eq!(runtime.read_reserved_control_view(), Some(renewed_view));
    let renewed = runtime
        .submit_shortcut_registration(
            &shell,
            &request(shortcut, "launcher", ShortcutAction::Consumer, 200),
            24,
        )
        .unwrap();
    let fired = runtime.keyboard_press(super_chord(1), 25);
    assert_eq!(
        fired.activation.unwrap().registration_id,
        renewed.registration_id
    );
}

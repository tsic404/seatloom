//! External-crate contract test for `FormView`: retaining the public view
//! handle across submission expiry must read empty without calling
//! `DisplayManager::poll()`.

use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use nix::unistd::getuid;
use seatloom_core::auth::{Authenticator, PendingAuthentication};
use seatloom_core::{
    AuthDecision, AuthRequest, HeadlessBackend, OutputConfig, SeatConfig, SeatState, SystemClock,
    UserIdentity,
};
use seatloomd::control::TrustedInputEvent;
use seatloomd::display_manager::{
    AcceptanceProbeResult, DisplayManager, DisplayManagerConfig, DisplayOutput,
};
use seatloomd::{start_with_backend_mode, DaemonConfig};

struct StaticAuth;

struct StaticPending;

impl PendingAuthentication for StaticPending {
    fn finish(self: Box<Self>, _permit: &mut dyn seatloom_core::auth::AuthPermit) -> AuthDecision {
        AuthDecision::Success {
            identity: UserIdentity {
                name: "alice".to_string(),
                uid: 1000,
                gid: 1000,
                home: std::path::PathBuf::from("/home/alice"),
                shell: std::path::PathBuf::from("/bin/sh"),
                pam_env: Vec::new(),
                account_fact: None,
            },
            session: None,
        }
    }
}

impl Authenticator for StaticAuth {
    fn start(&self, _request: AuthRequest) -> Result<Box<dyn PendingAuthentication>, String> {
        Ok(Box::new(StaticPending))
    }

    fn service_name(&self) -> Option<&str> {
        Some("seatloom")
    }
}

fn press_key(manager: &mut DisplayManager, challenge: (u64, u32), code: u32) {
    for pressed in [true, false] {
        manager.handle_event(&TrustedInputEvent {
            challenge_id: challenge.0,
            challenge_generation: challenge.1,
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

fn type_ascii(manager: &mut DisplayManager, challenge: (u64, u32), text: &str) {
    for ch in text.chars() {
        let code = match ch {
            'a' => 30,
            'c' => 46,
            'e' => 18,
            'h' => 35,
            'i' => 23,
            'l' => 38,
            'n' => 49,
            'r' => 19,
            't' => 20,
            'u' => 22,
            '2' => 3,
            other => panic!("unexpected test char {other}"),
        };
        press_key(manager, challenge, code);
    }
}

#[test]
fn retained_external_form_view_reads_empty_after_deadline_without_poll() {
    let dir = tempfile::tempdir().expect("temp dir");
    let seat = SeatConfig {
        seat_id: 1,
        outputs: vec![OutputConfig::standard("primary", 640, 480)],
    };
    let handle = start_with_backend_mode(
        DaemonConfig {
            producer_socket: dir.path().join("producer.sock"),
            control_socket: dir.path().join("control.sock"),
            seat,
            authority_uid: getuid().as_raw(),
            trusted_supervisor: None,
        },
        Box::new(HeadlessBackend::new(Arc::new(SystemClock))),
        true,
    )
    .expect("managed daemon starts");

    let config = DisplayManagerConfig {
        login_accept_timeout: Duration::from_millis(80),
        session_command: Some(std::path::PathBuf::from("/usr/libexec/seatloom-session")),
        ..DisplayManagerConfig::default()
    };
    let mut manager = DisplayManager::with_authority(
        handle.engine(),
        vec![DisplayOutput {
            output_id: 1,
            width: 640,
            height: 480,
        }],
        config,
        Some(Arc::new(StaticAuth)),
        None,
        handle.trusted_input_handle(),
        Some(handle.display_commands()),
        handle.revocation_authority(),
    );
    manager.set_acceptance_probe(Arc::new(|| AcceptanceProbeResult::Pending));
    manager.start().expect("display manager start");
    assert_eq!(
        handle.engine().lock().expect("engine").system().state(),
        SeatState::Greeter
    );

    // Keep one public `FormView` handle obtained from the real DisplayManager.
    let retained = manager.view();
    let challenge = retained.challenge().expect("initial challenge");
    type_ascii(&mut manager, (challenge.id, challenge.generation), "alice");
    press_key(&mut manager, (challenge.id, challenge.generation), 28);
    type_ascii(
        &mut manager,
        (challenge.id, challenge.generation),
        "hunter2",
    );

    assert_eq!(retained.account(), "alice");
    assert_eq!(retained.secret_len(), 7);
    assert_eq!(retained.challenge(), Some(challenge));
    assert!(retained.can_submit());

    // Submit and wait past the original deadline without ever calling `poll()`.
    press_key(&mut manager, (challenge.id, challenge.generation), 28);
    let wait_until = Instant::now() + Duration::from_millis(160);
    while Instant::now() < wait_until {
        thread::sleep(Duration::from_millis(10));
    }

    // Reading through the exact same retained public handle must reflect the
    // authority's expiry decision without `poll()`.
    assert_eq!(retained.account(), "");
    assert_eq!(retained.secret_len(), 0);
    assert_eq!(retained.challenge(), None);
    assert!(!retained.can_submit());
}
